package main

import (
	"os"

	"tattle/internal/tattle"
)

func main() {
	os.Exit(tattle.RealMain(os.Args[1:]))
}
