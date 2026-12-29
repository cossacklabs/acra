/*
Copyright 2018, Cossack Labs Limited

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package postgresql

import (
	"fmt"

	pg_query "github.com/cossacklabs/pg_query_go/v5"
)

// cteValuesSource describes an INSERT whose rows are staged in a VALUES-list
// common table expression and inserted with "INSERT ... SELECT ... FROM <cte>":
//
//	WITH incoming (id, data) AS (VALUES ($1, $2), ($3, $4))
//	INSERT INTO items (id, data) SELECT id, data FROM incoming
//
// Such a statement has no VALUES list of its own, so the values of the encrypted
// columns have to be looked up in the tuples of the CTE.
type cteValuesSource struct {
	// columnNames are the names of the CTE columns: the explicit aliases, if any,
	// otherwise the PostgreSQL defaults column1, column2, ...
	columnNames []string
	// rows[j][i] is the i-th expression of the j-th VALUES tuple.
	rows [][]*pg_query.Node
}

// cteInsertValue is an expression from a VALUES tuple of the CTE together with
// the name of the INSERT column that receives it.
type cteInsertValue struct {
	value      *pg_query.Node
	columnName string
}

// findCTEValuesSource returns the VALUES-list CTE the INSERT reads its rows from,
// or nil if the rows don't come from such a CTE. Only the plain shape
// "SELECT <columns> FROM <cte>" is recognized; joins, subselects and CTEs defined
// by a SELECT instead of VALUES are left to the previous behavior of the encryptor.
func findCTEValuesSource(insert *pg_query.InsertStmt) *cteValuesSource {
	selectStmt := insert.GetSelectStmt().GetSelectStmt()
	if selectStmt == nil || len(selectStmt.GetValuesLists()) > 0 {
		return nil
	}
	// The WITH clause may be attached to the INSERT or to the SELECT.
	withClause := insert.GetWithClause()
	if withClause == nil {
		withClause = selectStmt.GetWithClause()
	}
	if withClause == nil {
		return nil
	}
	// The SELECT must read from a single relation: the CTE itself.
	if len(selectStmt.GetFromClause()) != 1 || selectStmt.GetFromClause()[0].GetRangeVar() == nil {
		return nil
	}
	cteName := selectStmt.GetFromClause()[0].GetRangeVar().GetRelname()
	for _, cteNode := range withClause.GetCtes() {
		if cte := cteNode.GetCommonTableExpr(); cte != nil && cte.GetCtename() == cteName {
			return newCTEValuesSource(cte)
		}
	}
	return nil
}

// newCTEValuesSource describes a CTE defined by a VALUES list, or returns nil
// if the CTE is defined by anything else.
func newCTEValuesSource(cte *pg_query.CommonTableExpr) *cteValuesSource {
	valuesLists := cte.GetCtequery().GetSelectStmt().GetValuesLists()
	if len(valuesLists) == 0 {
		return nil
	}
	source := &cteValuesSource{rows: make([][]*pg_query.Node, 0, len(valuesLists))}
	for _, valuesList := range valuesLists {
		items := valuesList.GetList().GetItems()
		if len(items) == 0 {
			return nil
		}
		source.rows = append(source.rows, items)
	}
	if len(cte.GetAliascolnames()) == len(source.rows[0]) {
		for _, alias := range cte.GetAliascolnames() {
			source.columnNames = append(source.columnNames, alias.GetString_().GetSval())
		}
	} else {
		// PostgreSQL names the columns of a CTE without aliases column1, column2, ...
		for i := range source.rows[0] {
			source.columnNames = append(source.columnNames, fmt.Sprintf("column%d", i+1))
		}
	}
	return source
}

// insertValues returns every expression of the CTE's VALUES tuples together with
// the INSERT column that receives it. The i-th target of the SELECT feeds the i-th
// column of the INSERT, so a target that is a plain reference to a CTE column
// maps the whole CTE column onto that INSERT column. Targets of any other kind
// (bare placeholders, expressions, "*") are skipped.
func (source *cteValuesSource) insertValues(insert *pg_query.InsertStmt, columns []string) []cteInsertValue {
	targets := insert.GetSelectStmt().GetSelectStmt().GetTargetList()
	columnIndexes := make([]int, len(columns))
	for i := range columns {
		columnIndexes[i] = -1
		if i < len(targets) {
			columnIndexes[i] = source.columnIndex(targets[i].GetResTarget().GetVal().GetColumnRef())
		}
	}

	var values []cteInsertValue
	for _, items := range source.rows {
		for i, columnIndex := range columnIndexes {
			if columnIndex >= 0 && columnIndex < len(items) {
				values = append(values, cteInsertValue{value: items[columnIndex], columnName: columns[i]})
			}
		}
	}
	return values
}

// columnIndex returns the position of the CTE column referenced by columnRef,
// or -1 if columnRef doesn't reference a column of the CTE by name.
func (source *cteValuesSource) columnIndex(columnRef *pg_query.ColumnRef) int {
	if columnRef == nil {
		return -1
	}
	fields := columnRef.GetFields()
	switch len(fields) {
	case 1:
		// unqualified reference: "data"
	case 2:
		// qualified reference: "incoming.data" or "inc.data" for "FROM incoming AS inc"
		fields = fields[1:]
	default:
		return -1
	}
	columnName := fields[0].GetString_().GetSval()
	for i, name := range source.columnNames {
		if name == columnName {
			return i
		}
	}
	return -1
}
