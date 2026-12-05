package ui

import "embed"

// DistFS holds the embedded static Web UI assets under dist/.
//
//go:embed dist/*
var DistFS embed.FS
