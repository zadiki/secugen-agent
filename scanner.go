package main

import (
	"context"
	"encoding/binary"
)

// scanner captures from a fingerprint reader attached to this till.
type scanner interface {
	// Capture waits up to timeoutMs for a finger of at least minQuality.
	// The code is an SGFDX error code; 0 means s is valid, 54 means no finger in time.
	Capture(ctx context.Context, timeoutMs, minQuality int) (s *scan, code uint32)
}

type scan struct {
	Pixels        []byte // 8-bit grayscale, row-major, top row first
	Width, Height int
	DPI           int
	Quality       int // SGFPM_GetImageQuality, 0-100
	NFIQ          int // 1 (best) to 5; 0 when the SDK cannot compute it
	Serial        string
}

// SGFDX error codes (FDx SDK Pro programming manual, 8.7), plus errAgent for this agent's own failures.
const (
	errNone           = 0
	errTimeout        = 54
	errDeviceNotFound = 55
	errAgent          = 9000
)

var errorDescriptions = map[uint32]string{
	1:        "SGFPM object creation failed",
	2:        "Function call failed",
	3:        "Invalid parameter used",
	5:        "SecuGen SDK (sgfplib.dll) could not be loaded",
	6:        "Device driver loading failed",
	7:        "Algorithm DLL loading failed",
	51:       "Cannot find driver sys file",
	52:       "Chip initialization failed",
	53:       "Image data lost",
	54:       "Timeout: no finger placed on the reader",
	55:       "Fingerprint reader not found",
	56:       "Driver file load failed",
	57:       "Wrong image",
	58:       "Lack of USB bandwidth",
	59:       "Device is already open",
	60:       "Serial number does not exist",
	61:       "Unsupported device",
	errAgent: "Fingerprint reader is busy",
}

func errorDescription(code uint32) string {
	if d, ok := errorDescriptions[code]; ok {
		return d
	}
	return "SecuGen error"
}

// encodeBMP writes an 8-bit grayscale BMP, the same layout SgiBioSrv returns as BMPBase64,
// so fp-matcher decodes new scans exactly like existing enrollments.
func encodeBMP(pix []byte, width, height, dpi int) []byte {
	const headerSize = 14 + 40 + 256*4
	stride := (width + 3) &^ 3
	size := headerSize + stride*height
	b := make([]byte, size)
	le := binary.LittleEndian

	b[0], b[1] = 'B', 'M'
	le.PutUint32(b[2:], uint32(size))
	le.PutUint32(b[10:], headerSize)

	le.PutUint32(b[14:], 40)
	le.PutUint32(b[18:], uint32(width))
	le.PutUint32(b[22:], uint32(height)) // positive: rows stored bottom-up
	le.PutUint16(b[26:], 1)
	le.PutUint16(b[28:], 8)
	le.PutUint32(b[34:], uint32(stride*height))
	ppm := uint32(float64(dpi)/0.0254 + 0.5)
	le.PutUint32(b[38:], ppm)
	le.PutUint32(b[42:], ppm)
	le.PutUint32(b[46:], 256)
	le.PutUint32(b[50:], 256)

	for i := 0; i < 256; i++ {
		p := b[54+i*4:]
		p[0], p[1], p[2] = byte(i), byte(i), byte(i)
	}
	for y := 0; y < height; y++ {
		copy(b[headerSize+(height-1-y)*stride:], pix[y*width:(y+1)*width])
	}
	return b
}
