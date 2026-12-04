package cmd_test

import (
	"fmt"
	"io"
	"os"

	"github.com/sosheskaz/swys/cmd"
)

func ExampleNewCommandWithCompletions() {
	root := cmd.NewCommandWithCompletions()
	root.SetOut(os.Stdout)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"__completeNoDesc", "http", "--select", "bo"})
	if err := root.Execute(); err != nil {
		fmt.Println(err)
	}

	// Output:
	// body
	// :4
}
