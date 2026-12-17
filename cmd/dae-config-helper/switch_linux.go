package main

import (
	"os"
	"syscall"
)

func lockDAE() (*os.File, error) {
	file, err := os.OpenFile("/run/ty-gateway-dae-switch.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
