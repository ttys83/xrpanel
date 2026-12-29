//go:build !linux

package main

import (
	"context"
	"errors"
)

func ttyCode(context.Context) (string, error) {
	return "", errors.New("automatic setup requires Linux with systemd")
}
