package server

import (
	"net/http"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/dataset"
)

type templateData struct {
	AssetPath          string
	HasMaxMind         bool
	HasIPLocate        bool
	Spamhaus           *dataset.SpamhausAttribution
	MaxLookupBodyBytes int
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	data := templateData{
		AssetPath:          s.assetPath,
		HasMaxMind:         s.service.HasMaxMind(),
		HasIPLocate:        s.service.HasIPLocate(),
		Spamhaus:           s.service.SpamhausAttribution(),
		MaxLookupBodyBytes: maxLookupBodyBytes,
	}
	if err := s.templates.ExecuteTemplate(w, "index.html", data); err != nil {
		s.logger.Error("render home", "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}
