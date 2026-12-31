//go:build ignore

package main

import (
	"log"
	"os"

	"github.com/cerberauth/vulnapi/internal/checklist"
)

func main() {
	source, err := checklist.Generate("..")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("builtin.go", source, 0o644); err != nil {
		log.Fatal(err)
	}
}
