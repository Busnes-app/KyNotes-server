//go:build kyhosted

package web

import "embed"

// The private hosted build embeds the Krotri web app (`KY_BRAND=krotri`, checked in
// as dist-krotri by `npm run build`).
//
//go:embed dist-krotri
var dist embed.FS

const distDir = "dist-krotri"
