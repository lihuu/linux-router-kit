package configfixture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaterializeAllScenarios(t *testing.T) {
	base := t.TempDir()
	for _, s := range AllScenarios() {
		t.Run(string(s), func(t *testing.T) {
			bf, err := Materialize(base, s)
			if err != nil {
				t.Fatalf("Materialize(%s) failed: %v", s, err)
			}
			info, err := os.Stat(bf.Root)
			if err != nil || !info.IsDir() {
				t.Fatalf("expected root dir %s", bf.Root)
			}
			// Every non-fresh scenario must have managed netplan + journal.
			if s != ScenarioFreshInstall {
				for _, rel := range []string{"etc/netplan/90-linux-router-kit.yaml", "var/lib/linux-router-kit/journal.json"} {
					st, err := os.Stat(filepath.Join(bf.Root, filepath.FromSlash(rel)))
					if err != nil {
						t.Fatalf("missing %s: %v", rel, err)
					}
					if st.Mode().Perm() != 0600 {
						t.Fatalf("%s mode = %o, want 0600", rel, st.Mode().Perm())
					}
				}
			}
		})
	}
}
