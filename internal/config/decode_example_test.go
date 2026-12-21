package config_test

import (
	"fmt"

	"github.com/sosheskaz/swys/internal/config"
)

func ExampleDecode() {
	cfg, err := config.Decode([]byte(`
[http]
timeout = "2m"
follow = false
`))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(*cfg.HTTP.Timeout, *cfg.HTTP.Follow)
	fmt.Println(cfg.HTTP.MaxRedirects == nil)
	// Output:
	// 2m false
	// true
}
