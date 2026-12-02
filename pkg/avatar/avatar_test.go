package avatar

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"runtime"
	"testing"

	"github.com/eswan18/identity/pkg/membudget"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestJPEG creates a minimal valid JPEG image for testing
func createTestJPEG(width, height int) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: 100, G: 150, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// createTestPNG creates a minimal valid PNG image for testing
func createTestPNG(width, height int) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: 100, G: 150, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func TestResizeImage_ValidJPEG(t *testing.T) {
	imgData, err := createTestJPEG(512, 512)
	require.NoError(t, err)

	resized, contentType, err := ResizeImage(bytes.NewReader(imgData), "image/jpeg")
	require.NoError(t, err)

	assert.Equal(t, "image/jpeg", contentType)
	assert.NotEmpty(t, resized)

	// Verify the resized image dimensions
	decoded, _, err := image.Decode(bytes.NewReader(resized))
	require.NoError(t, err)
	bounds := decoded.Bounds()
	assert.Equal(t, AvatarSize, bounds.Dx())
	assert.Equal(t, AvatarSize, bounds.Dy())
}

func TestResizeImage_ValidPNG(t *testing.T) {
	imgData, err := createTestPNG(300, 400)
	require.NoError(t, err)

	resized, contentType, err := ResizeImage(bytes.NewReader(imgData), "image/png")
	require.NoError(t, err)

	assert.Equal(t, "image/jpeg", contentType) // Output is always JPEG
	assert.NotEmpty(t, resized)

	// Verify the resized image dimensions
	decoded, _, err := image.Decode(bytes.NewReader(resized))
	require.NoError(t, err)
	bounds := decoded.Bounds()
	assert.Equal(t, AvatarSize, bounds.Dx())
	assert.Equal(t, AvatarSize, bounds.Dy())
}

func TestResizeImage_OversizedDimensions(t *testing.T) {
	// Create a very wide image that exceeds MaxImageDimension
	// We can't actually create a 10001x100 image easily, so we'll test the boundary
	imgData, err := createTestJPEG(MaxImageDimension+1, 100)
	require.NoError(t, err)

	_, _, err = ResizeImage(bytes.NewReader(imgData), "image/jpeg")
	require.Error(t, err)

	validationErr, ok := err.(*ValidationError)
	require.True(t, ok)
	assert.Contains(t, validationErr.Message, "dimensions too large")
}

func TestResizeImage_InvalidImageData(t *testing.T) {
	invalidData := []byte("this is not an image")

	_, _, err := ResizeImage(bytes.NewReader(invalidData), "image/jpeg")
	require.Error(t, err)

	validationErr, ok := err.(*ValidationError)
	require.True(t, ok)
	assert.Contains(t, validationErr.Message, "Failed to decode")
}

func TestResizeImage_UnsupportedFormat(t *testing.T) {
	imgData, err := createTestJPEG(100, 100)
	require.NoError(t, err)

	_, _, err = ResizeImage(bytes.NewReader(imgData), "image/bmp")
	require.Error(t, err)

	validationErr, ok := err.(*ValidationError)
	require.True(t, ok)
	assert.Contains(t, validationErr.Message, "Unsupported image format")
}

func TestExtractKeyFromURL(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected string
	}{
		{
			name:     "simple URL",
			url:      "https://example.com/avatars/user123.jpg",
			expected: "avatars/user123.jpg",
		},
		{
			name:     "URL with query params",
			url:      "https://example.com/avatars/user123.jpg?v=1234",
			expected: "avatars/user123.jpg",
		},
		{
			name:     "URL with fragment",
			url:      "https://example.com/avatars/user123.jpg#section",
			expected: "avatars/user123.jpg",
		},
		{
			name:     "URL with port",
			url:      "http://localhost:9000/bucket/avatars/user123.jpg",
			expected: "avatars/user123.jpg",
		},
		{
			name:     "empty URL",
			url:      "",
			expected: "",
		},
		{
			name:     "URL with single path segment",
			url:      "https://example.com/file.jpg",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractKeyFromURL(tt.url)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSplitPath(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected []string
	}{
		{
			name:     "simple path",
			path:     "/avatars/user123.jpg",
			expected: []string{"avatars", "user123.jpg"},
		},
		{
			name:     "multiple segments",
			path:     "/bucket/avatars/user123.jpg",
			expected: []string{"bucket", "avatars", "user123.jpg"},
		},
		{
			name:     "empty path",
			path:     "",
			expected: nil,
		},
		{
			name:     "trailing slash",
			path:     "/avatars/user123.jpg/",
			expected: []string{"avatars", "user123.jpg"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitPath(tt.path)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestExtensionForContentType(t *testing.T) {
	tests := []struct {
		contentType string
		expected    string
	}{
		{"image/jpeg", ".jpg"},
		{"image/png", ".png"},
		{"image/gif", ".gif"},
		{"image/webp", ".webp"},
		{"unknown/type", ".jpg"},
	}

	for _, tt := range tests {
		t.Run(tt.contentType, func(t *testing.T) {
			result := extensionForContentType(tt.contentType)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestValidationError(t *testing.T) {
	err := &ValidationError{Message: "test error message"}
	assert.Equal(t, "test error message", err.Error())
}

// pngHeaderOnly returns a PNG that is nothing but a signature and an IHDR chunk
// claiming width x height at 8-bit RGBA, followed by an empty IDAT and IEND.
// It costs a few dozen bytes to build, but a decoder that trusts the header
// allocates the full width*height*4 buffer before it notices the pixel data is
// missing -- which is the shape of a decompression bomb, without the test
// itself needing hundreds of megabytes to construct one.
func pngHeaderOnly(width, height uint32) []byte {
	chunk := func(typ string, data []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(data)))
		b.WriteString(typ)
		b.Write(data)
		_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
		return b.Bytes()
	}
	var ihdr bytes.Buffer
	_ = binary.Write(&ihdr, binary.BigEndian, width)
	_ = binary.Write(&ihdr, binary.BigEndian, height)
	ihdr.Write([]byte{8, 6, 0, 0, 0}) // 8-bit depth, RGBA, deflate, no filter, no interlace

	var out bytes.Buffer
	out.WriteString("\x89PNG\r\n\x1a\n")
	out.Write(chunk("IHDR", ihdr.Bytes()))
	out.Write(chunk("IDAT", nil))
	out.Write(chunk("IEND", nil))
	return out.Bytes()
}

// TestResizeImage_RejectsBombBeforeDecoding: an image whose header promises
// more pixels than the decode budget allows is refused from the header alone,
// before any pixel buffer is allocated. The dimensions are within
// MaxImageDimension on each side, so only the pixel budget can stop it.
func TestResizeImage_RejectsBombBeforeDecoding(t *testing.T) {
	data := pngHeaderOnly(9000, 9000) // 81 MP; ~324 MB as RGBA

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, err := ResizeImage(bytes.NewReader(data), "image/png")
	runtime.ReadMemStats(&after)

	require.Error(t, err)
	var validationErr *ValidationError
	require.ErrorAs(t, err, &validationErr)
	assert.Contains(t, validationErr.Message, "too large")

	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(8<<20),
		"refusing an oversized image must not allocate its pixel buffer (allocated %d bytes)", allocated)
}

// TestDecodeCost_ColorModels: the budget is charged per decoded byte, so the
// same pixel count costs more in a format that decodes to more bytes per pixel.
func TestDecodeCost_ColorModels(t *testing.T) {
	const w, h = 1000, 1000
	px := int64(w * h)
	cfg := func(m color.Model) image.Config { return image.Config{ColorModel: m, Width: w, Height: h} }
	crop := px * croppedCopyBytesPerPixel

	assert.Equal(t, px*4+crop, pixelCost(nil, "gif", cfg(color.RGBAModel)))
	assert.Equal(t, px*8+crop, pixelCost(nil, "gif", cfg(color.RGBA64Model)))
	assert.Equal(t, px*1+crop, pixelCost(nil, "gif", cfg(color.Palette{color.Black})))
}

// TestDecodeCost_PNG: png.DecodeConfig stops at IHDR, so it cannot see a tRNS
// chunk, which turns Gray into NRGBA and Gray16 into NRGBA64 when decoded.
// Gray PNGs are charged as if they had one. Adam7 interlacing holds a pass
// image beside the full one, so interlaced PNGs cost half again.
func TestDecodeCost_PNG(t *testing.T) {
	const w, h = 1000, 1000
	px := int64(w * h)
	crop := px * croppedCopyBytesPerPixel
	gray := image.Config{ColorModel: color.GrayModel, Width: w, Height: h}
	gray16 := image.Config{ColorModel: color.Gray16Model, Width: w, Height: h}

	plain := pngHeaderOnly(w, h)
	assert.Equal(t, px*4+crop, pixelCost(plain, "png", gray))
	assert.Equal(t, px*8+crop, pixelCost(plain, "png", gray16))

	interlaced := pngHeaderOnly(w, h)
	interlaced[28] = 1 // IHDR interlace method: Adam7
	assert.Equal(t, px*6+crop, pixelCost(interlaced, "png", gray))
}

// jpegHeader returns the start of a JPEG: SOI, an APP0 segment, then a start
// of frame with the given marker and component count.
func jpegHeader(sof byte, components byte) []byte {
	b := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x05, 'J', 'F', 'I'}
	segLen := 8 + 3*int(components)
	b = append(b, 0xFF, sof, byte(segLen>>8), byte(segLen), 8, 0x03, 0xE8, 0x03, 0xE8, components)
	for i := byte(0); i < components; i++ {
		b = append(b, i+1, 0x11, 0)
	}
	return b
}

// TestDecodeCost_JPEG: a progressive JPEG keeps 4 bytes of coefficients per
// pixel per component alongside the image; a CMYK JPEG is decoded as YCbCr
// plus K and then converted. A JPEG whose frame header cannot be found is
// charged as the worst case.
func TestDecodeCost_JPEG(t *testing.T) {
	const w, h = 1000, 1000
	px := int64(w * h)
	crop := px * croppedCopyBytesPerPixel
	ycc := image.Config{ColorModel: color.YCbCrModel, Width: w, Height: h}
	cmyk := image.Config{ColorModel: color.CMYKModel, Width: w, Height: h}

	assert.Equal(t, px*3+crop, pixelCost(jpegHeader(0xC0, 3), "jpeg", ycc), "baseline")
	assert.Equal(t, px*(3+12)+crop, pixelCost(jpegHeader(0xC2, 3), "jpeg", ycc), "progressive")
	assert.Equal(t, px*8+crop, pixelCost(jpegHeader(0xC0, 4), "jpeg", cmyk), "baseline CMYK")
	assert.Equal(t, px*(8+16)+crop, pixelCost(jpegHeader(0xC2, 4), "jpeg", cmyk), "progressive CMYK")
	assert.Equal(t, px*(3+16)+crop, pixelCost([]byte{0xFF, 0xD8}, "jpeg", ycc), "no frame header found")
}

// TestDecodeCost_IncludesResize: the full charge adds the resize and encode
// overhead to the pixel cost.
func TestDecodeCost_IncludesResize(t *testing.T) {
	cfg := image.Config{ColorModel: color.RGBAModel, Width: 3000, Height: 2000}
	assert.Equal(t, pixelCost(nil, "gif", cfg)+AvatarSize*2000*4+2<<20, decodeCost(nil, "gif", cfg))
}

// TestResizeImage_ThinImageIsCheap: a 10000x2 image is tiny decoded, and
// making a square avatar of it must stay tiny too. (imaging.Fill scaled the
// long side by 256/2 before cropping, which took ~1.5GiB.)
func TestResizeImage_ThinImageIsCheap(t *testing.T) {
	for _, dims := range [][2]int{{10000, 2}, {2, 10000}, {10000, 1}} {
		var buf bytes.Buffer
		require.NoError(t, png.Encode(&buf, image.NewGray(image.Rect(0, 0, dims[0], dims[1]))))

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out, _, err := ResizeImage(bytes.NewReader(buf.Bytes()), "image/png")
		runtime.ReadMemStats(&after)

		require.NoError(t, err, "%dx%d", dims[0], dims[1])
		decoded, _, err := image.Decode(bytes.NewReader(out))
		require.NoError(t, err)
		assert.Equal(t, AvatarSize, decoded.Bounds().Dx())
		assert.Equal(t, AvatarSize, decoded.Bounds().Dy())
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20),
			"%dx%d allocated %d bytes", dims[0], dims[1], after.TotalAlloc-before.TotalAlloc)
	}
}

// TestResizeImage_AcceptsTypicalPhoto: a 12 MP JPEG (a common phone photo)
// fits the budget.
func TestResizeImage_AcceptsTypicalPhoto(t *testing.T) {
	cost := pixelCost(jpegHeader(0xC0, 3), "jpeg", image.Config{ColorModel: color.YCbCrModel, Width: 4032, Height: 3024})
	assert.LessOrEqual(t, cost, int64(maxDecodeBytes))
}

// TestMaxDecodeFitsTheSharedBudget: an image the per-image limit admits must
// be admissible by the shared budget too, or it would wait and then fail as
// "busy" every time.
func TestMaxDecodeFitsTheSharedBudget(t *testing.T) {
	assert.LessOrEqual(t, int64(maxDecodeBytes), int64(membudget.Total))
}

// TestResizeImage_GIFFrameSmallerThanScreen: a GIF whose first frame covers
// only part of its logical screen is a valid image and must be accepted.
func TestResizeImage_GIFFrameSmallerThanScreen(t *testing.T) {
	frame := image.NewPaletted(image.Rect(10, 10, 110, 110), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	err := gif.EncodeAll(&buf, &gif.GIF{
		Image:  []*image.Paletted{frame},
		Delay:  []int{0},
		Config: image.Config{ColorModel: frame.Palette, Width: 200, Height: 200},
	})
	require.NoError(t, err)

	_, contentType, err := ResizeImage(bytes.NewReader(buf.Bytes()), "image/gif")
	require.NoError(t, err)
	assert.Equal(t, "image/jpeg", contentType)
}

// TestJPEGFrame_MatchesGoDecoderOnStuffedMarker: Go's decoder skips "\xff\x00"
// as two bytes and then scans junk up to the next 0xFF. A walker that instead
// read a length after it would skip the real (progressive) frame header here
// and land on a fake baseline one that the decoder never sees.
func TestJPEGFrame_MatchesGoDecoderOnStuffedMarker(t *testing.T) {
	data := []byte{0xFF, 0xD8, 0xFF, 0x00, 0x00, 0x30} // SOI, FF00, "length" 48
	sof2 := jpegHeader(0xC2, 3)[9:]                    // the SOF2 segment alone
	data = append(data, sof2...)
	for len(data) < 52 {
		data = append(data, 0)
	}
	data = append(data, jpegHeader(0xC0, 3)[9:]...) // decoy baseline SOF at 52

	progressive, components := jpegFrame(data)
	assert.True(t, progressive, "the decoder reads the SOF2 at offset 6 first")
	assert.Equal(t, 3, components)
}

// TestJPEGFrame_UnknownMarkerIsWorstCase: anything the decoder would reject
// (an unsupported SOFn, SOS before any frame) is charged as the worst case.
func TestJPEGFrame_UnknownMarkerIsWorstCase(t *testing.T) {
	for _, data := range [][]byte{
		{0xFF, 0xD8, 0xFF, 0xC3, 0x00, 0x0B, 8, 0, 1, 0, 1, 1, 1, 0x11, 0},
		{0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02},
		{0xFF, 0xD8, 0xFF, 0x01, 0x00, 0x02},
	} {
		progressive, components := jpegFrame(data)
		assert.True(t, progressive)
		assert.Equal(t, 4, components)
	}
}

// TestJPEGFrame_RealBaselineJPEG: a JPEG from the standard encoder (baseline,
// 3 components) is read as such, so ordinary photos aren't charged the worst
// case.
func TestJPEGFrame_RealBaselineJPEG(t *testing.T) {
	data, err := createTestJPEG(64, 48)
	require.NoError(t, err)
	progressive, components := jpegFrame(data)
	assert.False(t, progressive)
	assert.Equal(t, 3, components)
}
