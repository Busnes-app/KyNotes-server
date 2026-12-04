//go:build !kyhosted

package web

import "embed"

// dist is generated from web/ during the Docker build and checked in so local
// Go builds have the same embedded application as the release image. It is the
// Ky build; a kyhosted build embeds Krotri instead (embed_hosted.go).
//
//go:embed dist
var dist embed.FS

const distDir = "dist"
