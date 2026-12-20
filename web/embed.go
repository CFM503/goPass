package web

import "embed"

//go:embed index.html css/*.css js/*.js
var FS embed.FS
