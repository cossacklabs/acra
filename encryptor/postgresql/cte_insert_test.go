package postgresql

import (
	"context"
	"fmt"
	"strings"
	"testing"

	pg_query "github.com/cossacklabs/pg_query_go/v5"
	"github.com/stretchr/testify/mock"

	decryptor "github.com/cossacklabs/acra/decryptor/base"
	"github.com/cossacklabs/acra/decryptor/base/mocks"
	"github.com/cossacklabs/acra/encryptor/base/config"
)

// Batch inserts of some clients (e.g. sqlx) stage the rows in a VALUES-list CTE
// and insert them with "INSERT ... SELECT ... FROM <cte>". Such a statement has
// no VALUES list of its own, so the values of the encrypted columns have to be
// looked up in the tuples of the CTE.

const cteInsertConfig = `
schemas:
  - table: items
    columns: ["id", "data", "created_at", "region"]
    encrypted:
      - column: data
        data_type: str
`

const cteInsertEncryptedValue = "encrypted-value"

// testBoundValue is a text-format BoundValue that keeps its data in memory.
type testBoundValue struct {
	data []byte
}

func (value *testBoundValue) Format() decryptor.BoundValueFormat { return decryptor.TextFormat }

func (value *testBoundValue) Copy() decryptor.BoundValue {
	return &testBoundValue{data: append([]byte(nil), value.data...)}
}

func (value *testBoundValue) SetData(newData []byte, _ config.ColumnEncryptionSetting) error {
	value.data = newData
	return nil
}

func (value *testBoundValue) GetData(_ config.ColumnEncryptionSetting) ([]byte, error) {
	return value.data, nil
}

func (value *testBoundValue) Encode() ([]byte, error) { return value.data, nil }

func (value *testBoundValue) GetType() byte { return 0 }

func newCTEInsertEncryptor(t *testing.T) (*QueryDataEncryptor, context.Context) {
	t.Helper()
	schemaStore, err := config.MapTableSchemaStoreFromConfig([]byte(cteInsertConfig), config.UsePostgreSQL)
	if err != nil {
		t.Fatalf("can't parse config: %s", err)
	}
	queryEncryptor, err := NewQueryEncryptor(schemaStore, &testEncryptor{value: []byte(cteInsertEncryptedValue)})
	if err != nil {
		t.Fatal(err)
	}
	queryEncryptor.dataCoder = &PgQueryDBDataCoder{}

	ctx := decryptor.SetAccessContextToContext(context.Background(), decryptor.NewAccessContext(decryptor.WithClientID([]byte("test_client"))))
	clientSession := &mocks.ClientSession{}
	sessionData := make(map[string]interface{}, 2)
	clientSession.On("GetData", mock.Anything).Return(func(key string) interface{} {
		return sessionData[key]
	}, func(key string) bool {
		_, ok := sessionData[key]
		return ok
	})
	clientSession.On("SetData", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		sessionData[args[0].(string)] = args[1]
	})
	return queryEncryptor, decryptor.SetClientSessionToContext(ctx, clientSession)
}

func TestInsertFromCTEValuesEncryptsBoundValues(t *testing.T) {
	testcases := []struct {
		name             string
		query            string
		valuesCount      int
		encryptedIndexes []int
	}{
		{
			name:             "column aliases",
			query:            "WITH incoming (id, data, created_at, region) AS (VALUES ($1, $2, $3, $4), ($5, $6, $7, $8)) INSERT INTO items (id, data, created_at, region) SELECT id, data, created_at, region FROM incoming RETURNING *",
			valuesCount:      8,
			encryptedIndexes: []int{1, 5},
		},
		{
			name:             "placeholder outside of the CTE",
			query:            "WITH incoming (id, data, created_at) AS (VALUES ($1, $2, $3), ($4, $5, $6)) INSERT INTO items (id, data, created_at, region) SELECT id, data, created_at, $7 FROM incoming RETURNING *",
			valuesCount:      7,
			encryptedIndexes: []int{1, 4},
		},
		{
			name:             "default column names",
			query:            "WITH incoming AS (VALUES ($1, $2)) INSERT INTO items (id, data) SELECT column1, column2 FROM incoming",
			valuesCount:      2,
			encryptedIndexes: []int{1},
		},
		{
			name:             "qualified column names",
			query:            "WITH incoming (id, data) AS (VALUES ($1, $2)) INSERT INTO items (id, data) SELECT inc.id, inc.data FROM incoming AS inc",
			valuesCount:      2,
			encryptedIndexes: []int{1},
		},
		{
			name:             "WITH clause attached to SELECT",
			query:            "INSERT INTO items (id, data) WITH incoming AS (VALUES ($1, $2)) SELECT column1, column2 FROM incoming",
			valuesCount:      2,
			encryptedIndexes: []int{1},
		},
		{
			// "SELECT *" doesn't name the columns of the CTE, so they can't be mapped to the columns of the table.
			name:             "SELECT * is left unchanged",
			query:            "WITH incoming AS (VALUES ($1, $2)) INSERT INTO items (id, data) SELECT * FROM incoming",
			valuesCount:      2,
			encryptedIndexes: nil,
		},
		{
			name:             "CTE defined by SELECT is left unchanged",
			query:            "WITH incoming AS (SELECT id, data FROM other_items) INSERT INTO items (id, data) SELECT id, data FROM incoming",
			valuesCount:      0,
			encryptedIndexes: nil,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			queryEncryptor, ctx := newCTEInsertEncryptor(t)
			parseResult, err := pg_query.Parse(testcase.query)
			if err != nil {
				t.Fatalf("can't parse query: %s", err)
			}

			_, changed, err := queryEncryptor.OnQuery(ctx, NewOnQueryObjectFromStatement(parseResult))
			if err != nil {
				t.Fatalf("OnQuery failed: %s", err)
			}
			if changed != (len(testcase.encryptedIndexes) > 0) {
				t.Fatalf("OnQuery reported %t changes, expected %t", changed, len(testcase.encryptedIndexes) > 0)
			}

			values := make([]decryptor.BoundValue, testcase.valuesCount)
			for i := range values {
				values[i] = &testBoundValue{data: []byte(fmt.Sprintf("value-%d", i+1))}
			}
			newValues, changed, err := queryEncryptor.OnBind(ctx, parseResult, values)
			if err != nil {
				t.Fatalf("OnBind failed: %s", err)
			}
			if changed != (len(testcase.encryptedIndexes) > 0) {
				t.Fatalf("OnBind reported %t changes, expected %t", changed, len(testcase.encryptedIndexes) > 0)
			}

			for i, value := range newValues {
				data, err := value.GetData(nil)
				if err != nil {
					t.Fatalf("value %d: %s", i, err)
				}
				expected := fmt.Sprintf("value-%d", i+1)
				for _, encryptedIndex := range testcase.encryptedIndexes {
					if encryptedIndex == i {
						expected = cteInsertEncryptedValue
					}
				}
				if string(data) != expected {
					t.Errorf("value %d ($%d) is %q, expected %q", i, i+1, data, expected)
				}
			}
		})
	}
}

func TestInsertFromCTEValuesEncryptsLiterals(t *testing.T) {
	queryEncryptor, ctx := newCTEInsertEncryptor(t)
	query := "WITH incoming (id, data) AS (VALUES (1, 'first secret'), (2, 'second secret')) INSERT INTO items (id, data) SELECT id, data FROM incoming"

	newQuery, changed, err := queryEncryptor.OnQuery(ctx, NewOnQueryObjectFromQuery(query))
	if err != nil {
		t.Fatalf("OnQuery failed: %s", err)
	}
	if !changed {
		t.Fatal("OnQuery did not encrypt literal values of the encrypted column")
	}
	encryptedQuery, err := newQuery.Query()
	if err != nil {
		t.Fatalf("can't decode encrypted query: %s", err)
	}
	for _, plaintext := range []string{"first secret", "second secret"} {
		if strings.Contains(encryptedQuery, plaintext) {
			t.Errorf("encrypted query still contains %q: %s", plaintext, encryptedQuery)
		}
	}
	if count := strings.Count(encryptedQuery, cteInsertEncryptedValue); count != 2 {
		t.Errorf("encrypted query contains %d encrypted values, expected 2: %s", count, encryptedQuery)
	}
}
