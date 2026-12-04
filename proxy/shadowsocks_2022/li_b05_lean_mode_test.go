//go:build licloud_lean

package shadowsocks_2022

import "testing"

func TestLiCloudLeanSS2022ModeEnabled(t *testing.T) {
    if !liB05LeanSampledMode(){t.Fatal("lean SS2022 mode not selected")}
    t.Log("LICLOUD_LEAN_SS2022_NO_PER_TCP_SOCKET_REGISTRY=SELECTED")
}
