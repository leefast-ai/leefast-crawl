package mcpschema

// Definitions returns the on-machine tools for this build.
func Definitions() []map[string]any {
	return localDefinitions()
}
