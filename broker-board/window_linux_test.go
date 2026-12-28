package main

import (
	"os"
	"testing"
)

func saveAndUnset(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		prev, had := os.LookupEnv(k)
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unset %s: %v", k, err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(k, prev)
			} else {
				_ = os.Unsetenv(k)
			}
		})
	}
}

func TestPlatformInitDefaultsToForceSHM(t *testing.T) {
	saveAndUnset(t, "WEBKIT_DMABUF_RENDERER_FORCE_SHM", "WEBKIT_DISABLE_DMABUF_RENDERER", "GDK_BACKEND")

	platformInit()

	if got := os.Getenv("WEBKIT_DMABUF_RENDERER_FORCE_SHM"); got != "1" {
		t.Fatalf("WEBKIT_DMABUF_RENDERER_FORCE_SHM = %q, want %q", got, "1")
	}
	if got, ok := os.LookupEnv("WEBKIT_DISABLE_DMABUF_RENDERER"); ok {
		t.Fatalf("WEBKIT_DISABLE_DMABUF_RENDERER = %q, want unset", got)
	}
	if got := os.Getenv("GDK_BACKEND"); got != "wayland" {
		t.Fatalf("GDK_BACKEND = %q, want %q", got, "wayland")
	}
}

func TestPlatformInitPreservesExplicitForceSHM(t *testing.T) {
	saveAndUnset(t, "WEBKIT_DMABUF_RENDERER_FORCE_SHM", "WEBKIT_DISABLE_DMABUF_RENDERER", "GDK_BACKEND")
	t.Setenv("WEBKIT_DMABUF_RENDERER_FORCE_SHM", "0")

	platformInit()

	if got := os.Getenv("WEBKIT_DMABUF_RENDERER_FORCE_SHM"); got != "0" {
		t.Fatalf("WEBKIT_DMABUF_RENDERER_FORCE_SHM = %q, want %q", got, "0")
	}
	if got, ok := os.LookupEnv("WEBKIT_DISABLE_DMABUF_RENDERER"); ok {
		t.Fatalf("WEBKIT_DISABLE_DMABUF_RENDERER = %q, want unset", got)
	}
}

func TestPlatformInitRespectsExplicitDisableDMABUF(t *testing.T) {
	saveAndUnset(t, "WEBKIT_DMABUF_RENDERER_FORCE_SHM", "WEBKIT_DISABLE_DMABUF_RENDERER", "GDK_BACKEND")
	t.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")

	platformInit()

	if got, ok := os.LookupEnv("WEBKIT_DMABUF_RENDERER_FORCE_SHM"); ok {
		t.Fatalf("WEBKIT_DMABUF_RENDERER_FORCE_SHM = %q, want unset", got)
	}
	if got := os.Getenv("WEBKIT_DISABLE_DMABUF_RENDERER"); got != "1" {
		t.Fatalf("WEBKIT_DISABLE_DMABUF_RENDERER = %q, want %q", got, "1")
	}
}
