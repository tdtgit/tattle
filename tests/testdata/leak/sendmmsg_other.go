//go:build !linux

package main

import "errors"

func sendmmsg(int, []byte) error { return errors.New("sendmmsg requires linux") }
