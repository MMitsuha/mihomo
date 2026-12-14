package rewrite

import "strings"

// A rewrite buffers both the wire representation and decoded text in memory.
const maxRewriteBodySize = 1 << 20

var allowContentType = []string{
	"text/",
	"application/xhtml",
	"application/xml",
	"application/atom+xml",
	"application/json",
	"application/x-www-form-urlencoded",
}

func CanRewriteBody(contentLength int64, contentType string) bool {
	if contentLength <= 0 || contentLength > maxRewriteBodySize {
		return false
	}
	return canRewriteContentType(contentType)
}

func CanRewriteResponseBody(contentLength int64, contentType string) bool {
	if contentLength == 0 || contentLength > maxRewriteBodySize {
		return false
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
		return false
	}
	return canRewriteContentType(contentType)
}

func canRewriteContentType(contentType string) bool {
	contentType = strings.ToLower(contentType)
	if media, _, _ := strings.Cut(contentType, ";"); strings.HasPrefix(media, "application/") && strings.HasSuffix(strings.TrimSpace(media), "+json") {
		return true
	}
	for _, v := range allowContentType {
		if strings.HasPrefix(contentType, v) {
			return true
		}
	}
	return false
}
