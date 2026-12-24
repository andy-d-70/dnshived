// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package dnshived holds what is shipped from the root of the repository.
package dnshived

import _ "embed"

// Changelog is built in because systems may leave documentation files out of an installation.
//
//go:embed CHANGELOG.md
var Changelog string
