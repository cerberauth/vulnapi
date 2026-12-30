package scan

// AllSchemes is the Identity value key applying to every security scheme
// without its own value.
const AllSchemes = "*"

// Identity is a set of credentials checks replay requests with.
type Identity struct {
	Name string
	Role string
	// Values holds the credential of each security scheme, by name.
	Values map[string]string
}

// Value returns the credential of the identity for the security scheme name.
func (i Identity) Value(name string) (string, bool) {
	if value, ok := i.Values[name]; ok {
		return value, true
	}
	value, ok := i.Values[AllSchemes]
	return value, ok
}
