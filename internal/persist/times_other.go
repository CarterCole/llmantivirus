//go:build !darwin && !windows

package persist

import "os"

func birthTime(st os.FileInfo) float64 { return float64(st.ModTime().Unix()) }
