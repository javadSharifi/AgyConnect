package api

import (
	"io/fs"
	"net/http"

	"github.com/javadSharifi/AgyConnect/v2/ui"
)

// StaticHandler returns an http.Handler serving the embedded Web UI under ui/dist.
func StaticHandler() http.Handler {
	sub, err := fs.Sub(ui.DistFS, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.FileServer(http.FS(sub))
}
