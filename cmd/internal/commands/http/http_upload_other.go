//go:build !unix

package http

import "os"

const httpUploadOpenFlags = 0

// restoreHTTPUploadBlocking has nothing to restore without O_NONBLOCK.
func restoreHTTPUploadBlocking(*os.File) error { return nil }
