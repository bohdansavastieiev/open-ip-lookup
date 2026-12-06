package server

import "net/http"

type templateData struct {
	HasMaxMind          bool
	HasIPLocate         bool
	MaxLookupBodyBytes  int
	ShowSanctionsNotice bool
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	data := templateData{
		HasMaxMind:          s.service.HasMaxMind(),
		HasIPLocate:         s.service.HasIPLocate(),
		MaxLookupBodyBytes:  maxLookupBodyBytes,
		ShowSanctionsNotice: s.service.ShowSanctionsNotice(),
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
