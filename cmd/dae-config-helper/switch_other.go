//go:build !linux

package main

import (
	"errors"
	"os"
)

func lockDAE() (*os.File, error) {
	return nil, errors.New("DAE service control requires Linux")
}
