// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package main

import "context"

func runAsService(string, func(context.Context) error) (bool, error) { return false, nil }
