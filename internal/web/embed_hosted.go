//go:build kyhosted

package web

import "embed"

// The private hosted build embeds the Krotri web app (`KY_BRAND=krotri`, checked in
// as hosted/dist by `npm run build`).
//
//go:embed hosted/dist
var dist embed.FS

const distDir = "hosted/dist"
