package main

import (
	"crypto/tls"
	"os"
)

func main() {
	_ = &tls.Config{InsecureSkipVerify: true}
	_, _ = os.Open("config.json")
}
