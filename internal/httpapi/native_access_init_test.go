package httpapi

import "github.com/Busnes-app/kynotes-server/internal/auth"

// The fixtures' own device route (sso_logout_test.go).
func init() { auth.NativeDeviceRoutes["GET /device-protected"] = true }
