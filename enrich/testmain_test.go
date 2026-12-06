package enrich

import (
	"os"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
