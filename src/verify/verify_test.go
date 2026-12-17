package verify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/internal/logtest"
	"github.com/raci-sh/raci-manager/src/internal/schematest"
	"github.com/raci-sh/raci-manager/src/model"
	"github.com/raci-sh/raci-manager/src/view"
)

const realm model.RealmID = "com.example"

var allCodes = []Code{
	HashMismatch, SeqMismatch, UnsupportedVersion, PinMismatch, PinDowngrade, TornLine, ViewAhead,
	DanglingReference, ViewMismatch, StaleView, UnrecordedRule, IncompleteChange, NoMatchingRule,
	DescendantViolation, TreeViolation, ReadMismatch,
}

func checkSchema(t *testing.T, r *Report) {
	t.Helper()
	s, err := schematest.Compile(schematest.Report1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonical.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Validate(s, b); err != nil {
		t.Errorf("not a raci-report-1 report: %v\n%s", err, b)
	}
}

// TestSeveritiesMatchTheSchema checks the closed set of codes and their
// fixed severities against raci-report-1.
func TestSeveritiesMatchTheSchema(t *testing.T) {
	if len(DefaultSeverity) != len(allCodes) {
		t.Errorf("%d severities for %d codes", len(DefaultSeverity), len(allCodes))
	}
	s, err := schematest.Compile(schematest.Report1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range allCodes {
		r := NewReport(realm, eventlog.EmptyHead)
		r.Add(c, realm, "x")
		b, _ := canonical.Marshal(r)
		if err := schematest.Validate(s, b); err != nil {
			t.Errorf("%s: %v", c, err)
		}
		r.Findings[0].Severity = map[Severity]Severity{Error: Warning, Warning: Error}[r.Findings[0].Severity]
		b, _ = canonical.Marshal(r)
		if schematest.Validate(s, b) == nil {
			t.Errorf("%s: the schema accepts the other severity", c)
		}
	}
}

func TestSortAndExitCode(t *testing.T) {
	r := NewReport(realm, eventlog.EmptyHead)
	if r.ExitCode() != 0 {
		t.Error("an empty report exits 0")
	}
	r.Add(StaleView, realm, "b")
	r.Add(NoMatchingRule, realm, "a")
	if r.ExitCode() != 0 {
		t.Error("warnings only exit 0")
	}
	r.Add(TornLine, realm, "z")
	r.Add(HashMismatch, "com.z", "a")
	r.Add(HashMismatch, realm, "b")
	r.Add(HashMismatch, realm, "a")
	r.Sort()
	var got []string
	for _, f := range r.Findings {
		got = append(got, string(f.Code)+"/"+string(f.Realm)+"/"+f.Detail)
	}
	want := "hash-mismatch/com.example/a,hash-mismatch/com.example/b,hash-mismatch/com.z/a,torn-line/com.example/z," +
		"no-matching-rule/com.example/a,stale-view/com.example/b"
	if strings.Join(got, ",") != want {
		t.Errorf("order:\n%s\nwant\n%s", strings.Join(got, ","), want)
	}
	if r.ExitCode() != 1 {
		t.Error("an error exits 1")
	}
}

// wantCodes checks the findings' codes, in report order, comma-separated,
// and the report against its schema.
func wantCodes(t *testing.T, r *Report, want string) {
	t.Helper()
	var got []string
	for _, f := range r.Findings {
		got = append(got, string(f.Code))
	}
	if strings.Join(got, ",") != want {
		t.Errorf("codes: got %q, want %q\n%+v", strings.Join(got, ","), want, r.Findings)
	}
	checkSchema(t, r)
}

func sample(t *testing.T) *logtest.Builder {
	b := logtest.New(t, realm)
	b.Change(logtest.NewRes("billing", "module", nil))
	b.Change(logtest.Entry(event.EntryAdd, logtest.Ref(realm, "billing"), "deliver", "github:bob", "", "AR"))
	return b
}

func viewOf(t *testing.T, res eventlog.Result) []byte {
	t.Helper()
	v, err := view.Build(realm, res, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func headOnly(h eventlog.Head) []byte {
	return []byte(`{"log":{"head_hash":"` + string(h.Hash) + `","head_seq":` + strings.TrimSpace(string(mustJSON(h.Seq))) + `}}`)
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestCheckGoodLog(t *testing.T) {
	b := sample(t)
	res := b.Read()
	r := Check(realm, res, viewOf(t, res), nil)
	wantCodes(t, r, "")
	if r.LogHead != res.Head || r.LogHead.Seq != 4 || r.ExitCode() != 0 {
		t.Errorf("report: %+v", r)
	}
	wantCodes(t, Check(realm, res, nil, nil), "")
	empty := eventlog.Check(nil)
	wantCodes(t, Check(realm, empty, viewOf(t, empty), nil), "")
}

func TestCheckView(t *testing.T) {
	b := sample(t)
	early := b.Read()
	earlyView := viewOf(t, early)
	b.Change(logtest.Entry(event.EntryUpdate, logtest.Ref(realm, "billing"), "deliver", "github:bob", "AR", "A"))
	res := b.Read()

	r := Check(realm, res, earlyView, nil)
	wantCodes(t, r, "stale-view")
	if r.ExitCode() != 0 {
		t.Error("a stale view alone exits 0")
	}
	wantCodes(t, Check(realm, early, viewOf(t, res), nil), "view-ahead")
	empty := eventlog.Check(nil)
	wantCodes(t, Check(realm, res, viewOf(t, empty), nil), "stale-view")

	// A stale view is compared with the log up to its head.
	var stale map[string]any
	if err := json.Unmarshal(earlyView, &stale); err != nil {
		t.Fatal(err)
	}
	stale["entries"] = []any{}
	tamperedStale, _ := canonical.Marshal(stale)
	wantCodes(t, Check(realm, res, tamperedStale, nil), "view-mismatch,stale-view")
	// A view reflects whole changes only.
	first := res.Events[0]
	wantCodes(t, Check(realm, res, headOnly(eventlog.Head{Seq: first.Seq, Hash: first.Hash}), nil), "view-mismatch,stale-view")
	wantCodes(t, Check(realm, res, []byte{}, nil), "view-ahead")
	wantCodes(t, Check(realm, res, []byte("{"), nil), "view-ahead")

	// Same head, other content.
	var doc map[string]any
	if err := json.Unmarshal(viewOf(t, res), &doc); err != nil {
		t.Fatal(err)
	}
	doc["entries"] = []any{}
	tampered, _ := canonical.Marshal(doc)
	wantCodes(t, Check(realm, res, tampered, nil), "view-mismatch")
	// Same content, other bytes.
	pretty, _ := json.MarshalIndent(json.RawMessage(viewOf(t, res)), "", " ")
	wantCodes(t, Check(realm, res, pretty, nil), "view-mismatch")
}

func TestCheckReplayFindings(t *testing.T) {
	b := sample(t)
	cid, ids := b.Unfinished(logtest.NewRes("audit", "audit", nil))
	b.Commit(cid, ids, event.Outcome{Status: event.Applied}, event.Finding{Code: "no-matching-rule", Detail: "audit"})
	b.Change(logtest.NewRes("x", "audit", &model.ResourceRef{Realm: "com", ID: "root"}))
	res := b.Read()

	r := Check(realm, res, nil, nil)
	wantCodes(t, r, "dangling-reference,no-matching-rule")
	if f := r.Findings[1]; f.Detail != "audit" || f.Severity != Warning || f.Realm != realm {
		t.Errorf("recorded finding: %+v", f)
	}
	if !strings.HasPrefix(r.Findings[0].Detail, "seq 7: ") {
		t.Errorf("detail: %q", r.Findings[0].Detail)
	}

	ancestors := func(ref model.ResourceRef) bool { return ref.Realm == "com" }
	wantCodes(t, Check(realm, res, nil, ancestors), "no-matching-rule")

	// A log that is not walked carries no marker findings (RACIFILE-033).
	tampered := eventlog.Check([]byte(strings.Replace(string(b.Data()), `"github:bob"`, `"github:eve"`, 1)))
	wantCodes(t, Check(realm, tampered, nil, ancestors), "hash-mismatch")

	b.Unfinished(logtest.NewRes("y", "audit", nil))
	res = b.Read()
	// The view is current, but the log cannot be replayed: no comparison.
	wantCodes(t, Check(realm, res, headOnly(res.Head), ancestors), "incomplete-change,no-matching-rule")
}

// withLine appends a line of format version raci, chained after the log.
func withLine(t *testing.T, b *logtest.Builder, raci string) []byte {
	t.Helper()
	last := b.Events[len(b.Events)-1]
	line, _ := last.Line()
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatal(err)
	}
	m["raci"], m["seq"], m["prev_hash"], m["id"] = raci, last.Seq+1, string(last.Hash), b.UUID()
	delete(m, "hash")
	body, _ := canonical.Marshal(m)
	h, err := event.HashLine(body)
	if err != nil {
		t.Fatal(err)
	}
	m["hash"] = string(h)
	out, _ := canonical.Marshal(m)
	return append(b.Data(), append(out, '\n')...)
}

func TestCheckLogProblems(t *testing.T) {
	b := sample(t)
	goodView := viewOf(t, b.Read())
	b.Unfinished(logtest.NewRes("audit", "audit", nil))

	// An unsupported version: the log is not replayed, so no
	// incomplete-change, and only the codes that SPEC.md 4.1 allows.
	res := eventlog.Check(withLine(t, b, "2"))
	r := Check(realm, res, goodView, nil)
	wantCodes(t, r, "unsupported-version,stale-view")
	if !strings.HasPrefix(r.Findings[0].Detail, "line 6: ") {
		t.Errorf("detail: %q", r.Findings[0].Detail)
	}
	// Its view can be current: still no comparison.
	wantCodes(t, Check(realm, res, headOnly(res.Head), nil), "unsupported-version")

	// A torn line is not replayed, but the lines before it are: a crash
	// mid-change leaves an unfinished change. The view is not compared.
	torn := append(b.Data(), []byte(`{"raci":"1"`)...)
	wantCodes(t, Check(realm, eventlog.Check(torn), []byte("{}"), nil), "incomplete-change,torn-line,view-ahead")
	tornRes := eventlog.Check(torn)
	wantCodes(t, Check(realm, tornRes, headOnly(tornRes.Head), nil), "incomplete-change,torn-line")
	// Not even when nothing but the torn line is wrong.
	complete := sample(t)
	tornAfterComplete := eventlog.Check(append(complete.Data(), '{'))
	wantCodes(t, Check(realm, tornAfterComplete, headOnly(tornAfterComplete.Head), nil), "torn-line")

	// A broken chain at line 3: a view head past it may be in the unread
	// rest, one before it is not.
	broken := []byte(strings.Replace(string(sample(t).Data()), `"github:bob"`, `"github:eve"`, 1))
	res = eventlog.Check(broken)
	wantCodes(t, Check(realm, res, goodView, nil), "hash-mismatch")
	wantCodes(t, Check(realm, res, headOnly(eventlog.Head{Seq: 2, Hash: logtest.DigestA}), nil), "hash-mismatch,view-ahead")
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	logPath, viewPath := filepath.Join(dir, eventlog.FileName), filepath.Join(dir, view.FileName)

	r, err := Files(realm, logPath, viewPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantCodes(t, r, "")

	b := sample(t)
	if err := os.WriteFile(logPath, b.Data(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := view.Rebuild(viewPath, realm, b.Read(), nil); err != nil {
		t.Fatal(err)
	}
	r, err = Files(realm, logPath, viewPath, nil)
	if err != nil || r.LogHead.Seq != 4 {
		t.Fatalf("%+v %v", r, err)
	}
	wantCodes(t, r, "")

	r, err = Log(realm, eventlog.Open(logPath))
	if err != nil || r.LogHead.Seq != 4 {
		t.Fatalf("Log: %+v %v", r, err)
	}
	wantCodes(t, r, "")
	if _, err := Log(realm, eventlog.Open(dir)); err == nil {
		t.Error("Log of a directory")
	}

	if _, err := Files(realm, logPath, dir, nil); err == nil {
		t.Error("a directory as the view")
	}
	if _, err := Files(realm, dir, viewPath, nil); err == nil {
		t.Error("a directory as the log")
	}
}
