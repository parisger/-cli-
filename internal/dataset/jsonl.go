package dataset

import (
	"bufio"
	"encoding/json"
	"io"
	"sync"
)

type JSONLWriter struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func NewJSONLWriter(w io.Writer) *JSONLWriter {
	return &JSONLWriter{w: bufio.NewWriterSize(w, 256*1024)}
}

func (jw *JSONLWriter) Write(v any) error {
	jw.mu.Lock()
	defer jw.mu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := jw.w.Write(b); err != nil {
		return err
	}
	if err := jw.w.WriteByte('\n'); err != nil {
		return err
	}
	return jw.w.Flush()
}

