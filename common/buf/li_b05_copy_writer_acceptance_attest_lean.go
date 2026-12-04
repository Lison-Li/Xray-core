//go:build licloud_lean && b05writerqa

package buf

// Final-Writer callback is deliberately removed in lean sampled builds.
// Strict Writer admission must never borrow the normal QA attestation.
func LiCopyWriterAcceptanceHookReady() bool { return false }
