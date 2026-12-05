//go:build !ios

package authcache

import "github.com/sandertv/gophertunnel/minecraft/auth"

var platformAuth = auth.AndroidConfig
