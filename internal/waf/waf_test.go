package waf

import "testing"

func TestHasAction(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "allow action",
			raw:  `SecRule REQUEST_URI "@streq /allow" "id:1234,phase:1,allow,nolog"`,
			want: true,
		},
		{
			name: "allow text in operator and message",
			raw:  `SecRule REQUEST_URI "@streq /allow" "id:1234,phase:1,pass,msg:'matched,allow,text'"`,
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasAction(tc.raw, "allow"); got != tc.want {
				t.Fatalf("hasAction() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestRemovedRuleIDs(t *testing.T) {
	directives := `# SecRuleRemoveById 1
SecRuleRemoveById 930120 \
	911100 920420
SecRuleRemoveById 930120 # duplicate
SecRuleUpdateTargetById 932235 REQUEST_URI
`
	want := []string{"930120", "911100", "920420"}
	got := removedRuleIDs(directives)
	if len(got) != len(want) {
		t.Fatalf("removedRuleIDs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("removedRuleIDs() = %v, want %v", got, want)
		}
	}
}
