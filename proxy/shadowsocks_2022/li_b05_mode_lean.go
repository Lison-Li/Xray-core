//go:build licloud_lean

package shadowsocks_2022

// Lean mode drops native per-socket revoke registry; sampled packet paths
// still verify the encrypted EIH against an authenticated session identity.
func liB05LeanSampledMode() bool {return true}
