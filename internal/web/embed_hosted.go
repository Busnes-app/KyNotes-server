//go:build kyhosted

package web

import "embed"

// The private hosted build embeds the Krotri web app (`KY_BRAND=krotri`, checked in
// as hosted/dist by `npm run build`). Vite copies web/public into both builds, so
// hosted/dist carries its own app-icon-192.png and app-icon-512.png (binary files, tracked
// like dist's); TestHostedBuildServesKrotri fetches every manifest icon as a PNG.
//
//go:embed hosted/dist
var dist embed.FS

const distDir = "hosted/dist"
