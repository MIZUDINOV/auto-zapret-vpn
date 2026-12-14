package nodehealth

import "strings"

const videoSuffix = ".googlevideo.com"

// CanonNode — каноническое имя узла видео: «rr4---sn-x.googlevideo.com» и
// «r4---sn-x.googlevideo.com» → «4---sn-x» (rN и rrN — один IP). Для прочих
// имён — пустая строка. Без аллокаций для имён в нижнем регистре.
func CanonNode(host string) string {
	host = strings.TrimSuffix(host, ".")
	if hasUpper(host) {
		host = strings.ToLower(host)
	}
	if !strings.HasSuffix(host, videoSuffix) {
		return ""
	}
	label := host[:len(host)-len(videoSuffix)]
	if strings.IndexByte(label, '.') >= 0 {
		return ""
	}
	i := strings.Index(label, "---sn-")
	if i <= 0 {
		return ""
	}
	switch {
	case strings.HasPrefix(label, "rr"):
		label = label[2:]
	case strings.HasPrefix(label, "r"):
		label = label[1:]
	default:
		return ""
	}
	// Между префиксом и «---sn-» — номер узла.
	n := strings.Index(label, "---sn-")
	if n <= 0 || len(label) == n+len("---sn-") {
		return ""
	}
	for j := 0; j < n; j++ {
		if label[j] < '0' || label[j] > '9' {
			return ""
		}
	}
	return label
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}
