//go:build !licloud_lean

package shadowsocks_2022

// Default retains full native TCP revoke tracking and live UDP map lookup.
func liB05LeanSampledMode() bool {return false}
