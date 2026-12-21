package config_test

import (
	"fmt"

	"github.com/sosheskaz/swys/internal/config"
)

func ExampleEdit() {
	file := []byte("[http]\nfollow = true  # follow redirects\n")
	updated, err := config.Edit(file, "http.timeout", "30s", "Whole request timeout.")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Print(string(updated))
	// Output:
	// [http]
	// follow = true  # follow redirects
	// # Whole request timeout.
	// timeout = "30s"
}
