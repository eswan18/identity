// Package avatar provides avatar image processing and validation.
package avatar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/disintegration/imaging"
	"github.com/eswan18/identity/pkg/membudget"
	"github.com/eswan18/identity/pkg/storage"
	"github.com/google/uuid"
)

const (
	// MaxAvatarSize is the maximum file size for avatar uploads (5MB). This is
	// the application-level image size cap, enforced by Upload below.
	MaxAvatarSize = 5 * 1024 * 1024
	// MaxAvatarRequestBodySize is the hard ceiling placed on the raw HTTP
	// request body of an avatar upload (multipart/form-data), via
	// http.MaxBytesReader, BEFORE any multipart parsing happens. It is
	// intentionally larger than MaxAvatarSize so that:
	//   - legitimate uploads (a ~5MB image, plus multipart boundaries/headers
	//     and the small csrf_token form field) are never rejected by the
	//     network-level cap, and
	//   - uploads that are moderately over MaxAvatarSize still reach the
	//     friendlier, more specific "File size exceeds the maximum of 5MB"
	//     validation error from Upload below (a 200 response with an inline
	//     error) instead of being hard-rejected by the network layer.
	// Only requests that are drastically oversized (the actual DoS scenario
	// this constant guards against: multi-megabyte-to-gigabyte bodies that
	// would otherwise be spooled to memory/disk in full before any size check
	// runs) are stopped here.
	MaxAvatarRequestBodySize = 10 * 1024 * 1024
	// AvatarSize is the target dimension for resized avatars.
	AvatarSize = 256
	// MaxImageDimension is the maximum width/height allowed. The pixel budget
	// (maxDecodeBytes) is what actually bounds decode memory; this caps extreme
	// aspect ratios.
	MaxImageDimension = 10000
)

// AllowedMimeTypes are the content types accepted for avatar uploads.
var AllowedMimeTypes = map[string]bool{
	"image/jpeg": true,
	"image/png":  true,
	"image/gif":  true,
	"image/webp": true,
}

// Service handles avatar operations.
type Service struct {
	storage storage.Storage
}

// NewService creates a new avatar service.
func NewService(storage storage.Storage) *Service {
	return &Service{storage: storage}
}

// Upload validates, resizes, and stores an avatar image.
// Returns the public URL of the stored avatar.
func (s *Service) Upload(ctx context.Context, userID string, file io.Reader, contentType string, size int64) (string, error) {
	// Validate userID is a valid UUID to prevent path traversal
	if _, err := uuid.Parse(userID); err != nil {
		return "", &ValidationError{"Invalid user ID"}
	}

	// Validate file size first (before reading into memory)
	if size > MaxAvatarSize {
		return "", &ValidationError{"File size exceeds the maximum of 5MB"}
	}

	// Read the file into memory for processing
	data, err := io.ReadAll(file)
	if err != nil {
		return "", fmt.Errorf("failed to read file: %w", err)
	}

	// Detect actual content type from file magic bytes (don't trust client header)
	detectedType := http.DetectContentType(data)
	if !AllowedMimeTypes[detectedType] {
		return "", &ValidationError{"File type not allowed. Please upload a JPEG, PNG, GIF, or WebP image."}
	}

	// Resize the image (this also validates it's a real image and checks dimensions)
	resizedData, outputContentType, err := resizeImageBytes(data, detectedType)
	if err != nil {
		return "", err
	}

	// Generate storage key
	ext := extensionForContentType(outputContentType)
	key := fmt.Sprintf("avatars/%s%s", userID, ext)

	// Upload to storage
	avatarURL, err := s.storage.Upload(ctx, key, bytes.NewReader(resizedData), outputContentType, int64(len(resizedData)))
	if err != nil {
		return "", fmt.Errorf("failed to upload avatar: %w", err)
	}

	return avatarURL, nil
}

// Delete removes a user's avatar from storage.
func (s *Service) Delete(ctx context.Context, currentURL string) error {
	if currentURL == "" {
		return nil
	}

	// Extract key from URL
	key := extractKeyFromURL(currentURL)
	if key == "" {
		return nil
	}

	return s.storage.Delete(ctx, key)
}

// maxDecodeBytes bounds the memory one avatar decode may use: the decoded
// pixel buffer, the decoder's working memory and the cropped square copy (see
// decodeCost).
// It is charged from the image header, before any pixel is decoded.
//
// It exists because a small file can declare an enormous image: an all-zero
// 10000x10000 PNG is under 400KB on the wire and 400MB decoded, and the pod's
// memory limit is 256Mi. Checking the decoded image's bounds afterwards, as
// this code used to, is too late -- the allocation that kills the process has
// already happened.
//
// 96MiB admits a 12MP phone JPEG (about 85MB by decodeCost). The decode then
// reserves its decodeCost from membudget.Default, which every other
// memory-heavy operation shares, so it must also fit inside membudget.Total.
const maxDecodeBytes = 96 << 20

// croppedCopyBytesPerPixel is what squaring the image adds on top of the
// decoded image: imaging.CropCenter copies the central square into a new NRGBA
// image (4 bytes per pixel, at most the whole source).
const croppedCopyBytesPerPixel = 4

// decodeCost estimates the peak bytes ResizeImage needs to decode and square
// an image: its decoded buffer, the decoder's working memory, and the cropped
// copy. data is the file (only its header is inspected), format and cfg are
// what image.DecodeConfig reported.
//
// Every estimate is an upper bound on what Go's decoders allocate, because
// the header is all there is to go on: a cost that is too low lets a small
// file allocate more than the shared budget said it would.
func decodeCost(data []byte, format string, cfg image.Config) int64 {
	return pixelCost(data, format, cfg) + resizeOverhead(cfg)
}

// resizeOverhead is what scaling the square and encoding the result add:
// imaging.Resize scales horizontally first, into an AvatarSize-wide NRGBA
// image as tall as the square, then vertically; the JPEG encoder and the
// final small images, measured, take under two mebibytes.
func resizeOverhead(cfg image.Config) int64 {
	side := int64(min(cfg.Width, cfg.Height))
	return AvatarSize*side*4 + 2<<20
}

// pixelCost is decodeCost without resizeOverhead: the decoded image, the
// decoder's working memory and the cropped copy.
func pixelCost(data []byte, format string, cfg image.Config) int64 {
	px := int64(cfg.Width) * int64(cfg.Height)
	bpp := modelBytesPerPixel(cfg.ColorModel)
	switch format {
	case "png":
		// png.DecodeConfig stops at IHDR, before any tRNS chunk, and a gray
		// image with tRNS decodes to NRGBA (Gray16 to NRGBA64).
		switch cfg.ColorModel {
		case color.GrayModel:
			bpp = 4
		case color.Gray16Model:
			bpp = 8
		}
		// Adam7: each pass is decoded into its own image beside the final
		// one; the largest pass is half the pixels.
		if pngInterlaced(data) {
			return px*bpp + px*bpp/2 + px*croppedCopyBytesPerPixel
		}
	case "jpeg":
		if cfg.ColorModel == color.CMYKModel {
			bpp = 8 // decoded as YCbCr plus a K plane, then converted to CMYK
		}
		// A progressive JPEG keeps every block's coefficients ([64]int32
		// per 8x8 block: 4 bytes per pixel) for each component until the
		// last scan. Subsampled components need less; this charges full size.
		if progressive, components := jpegFrame(data); progressive {
			bpp += 4 * int64(components)
		}
	}
	return px * (bpp + croppedCopyBytesPerPixel)
}

// modelBytesPerPixel is the size of one pixel of the image a stdlib decoder
// returns for this color model. Unknown models are charged as 16-bit RGBA,
// the most any of them allocates.
func modelBytesPerPixel(m color.Model) int64 {
	if _, ok := m.(color.Palette); ok {
		return 1
	}
	switch m {
	case color.GrayModel, color.AlphaModel:
		return 1
	case color.Gray16Model, color.Alpha16Model:
		return 2
	case color.YCbCrModel:
		return 3 // 4:4:4 worst case; subsampled JPEGs use less
	case color.RGBAModel, color.NRGBAModel, color.CMYKModel, color.NYCbCrAModel:
		return 4
	default:
		return 8
	}
}

// pngInterlaced reports whether a PNG's IHDR declares Adam7 interlacing:
// the byte after the 8-byte signature, the chunk length and type, and the
// width, height, bit depth, color type, compression and filter fields.
func pngInterlaced(data []byte) bool {
	return len(data) > 28 && data[28] == 1
}

// jpegFrame reports whether a JPEG is progressive and how many components it
// has, by walking its markers exactly as image/jpeg's decoder does (see the
// marker loop in (*decoder).decode): "\xff\x00" is skipped as two bytes,
// bytes before the next 0xFF are skipped, fill bytes are skipped, RSTn has no
// length, and only DHT, DQT, DRI, APPn and COM segments are skipped by
// length. Any disagreement with the decoder would let a file show this walker
// one frame header and the decoder another, so wherever the decoder would
// fail -- or this walker cannot be sure -- it reports the worst case
// (progressive, 4 components), which can only make the estimate higher.
func jpegFrame(data []byte) (progressive bool, components int) {
	const worstComponents = 4
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xD8 {
		return true, worstComponents
	}
	i := 2
	next := func() (byte, bool) {
		if i >= len(data) {
			return 0, false
		}
		b := data[i]
		i++
		return b, true
	}
	for {
		b0, ok0 := next()
		b1, ok1 := next()
		if !ok0 || !ok1 {
			return true, worstComponents
		}
		for b0 != 0xFF {
			b0 = b1
			if b1, ok1 = next(); !ok1 {
				return true, worstComponents
			}
		}
		marker := b1
		if marker == 0x00 {
			continue
		}
		for marker == 0xFF {
			if marker, ok1 = next(); !ok1 {
				return true, worstComponents
			}
		}
		if marker == 0xD9 { // EOI before any frame
			return true, worstComponents
		}
		if marker >= 0xD0 && marker <= 0xD7 { // RSTn
			continue
		}
		hi, okh := next()
		lo, okl := next()
		if !okh || !okl {
			return true, worstComponents
		}
		n := int(hi)<<8 + int(lo) - 2
		if n < 0 {
			return true, worstComponents
		}
		switch {
		case marker == 0xC0 || marker == 0xC1 || marker == 0xC2: // the SOFs the decoder supports
			// precision(1) height(2) width(2) components(1)
			if i+5 >= len(data) {
				return true, worstComponents
			}
			return marker == 0xC2, int(data[i+5])
		case marker == 0xC4, marker == 0xDB, marker == 0xDD, // DHT, DQT, DRI
			marker >= 0xE0 && marker <= 0xEF, marker == 0xFE: // APPn, COM
			i += n
		default: // SOS before a frame, other SOFn, unknown: the decoder fails
			return true, worstComponents
		}
	}
}

// ResizeImage resizes an image to the standard avatar dimensions.
// Returns the resized image data and content type (always JPEG for consistency).
func ResizeImage(input io.Reader, contentType string) ([]byte, string, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read image: %w", err)
	}
	return resizeImageBytes(data, contentType)
}

// resizeImageBytes is ResizeImage on bytes already in memory.
//
// The image header is read and judged (dimensions, decodeCost) before the
// image is decoded, so an image too large to process is refused without its
// pixels ever being allocated.
func resizeImageBytes(data []byte, contentType string) ([]byte, string, error) {
	var decode func(io.Reader) (image.Image, error)
	switch contentType {
	case "image/jpeg":
		decode = jpeg.Decode
	case "image/png":
		decode = png.Decode
	case "image/gif", "image/webp":
		// Use imaging library for gif/webp which handles more formats
		decode = func(r io.Reader) (image.Image, error) { return imaging.Decode(r) }
	default:
		return nil, "", &ValidationError{"Unsupported image format"}
	}

	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", &ValidationError{"Failed to decode image. Please ensure the file is a valid image."}
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, "", &ValidationError{"Invalid image dimensions"}
	}
	cost := decodeCost(data, format, cfg)
	if cfg.Width > MaxImageDimension || cfg.Height > MaxImageDimension || cost > maxDecodeBytes {
		return nil, "", &ValidationError{fmt.Sprintf(
			"Image dimensions too large. Please upload an image of at most about 12 megapixels and %dx%d pixels.",
			MaxImageDimension, MaxImageDimension)}
	}

	release, err := membudget.Default.Acquire(cost)
	if err != nil {
		if errors.Is(err, membudget.ErrBusy) {
			return nil, "", &ValidationError{"The server is busy. Please try again in a moment."}
		}
		return nil, "", err
	}
	defer release()

	img, err := decode(bytes.NewReader(data))
	if err != nil {
		return nil, "", &ValidationError{"Failed to decode image. Please ensure the file is a valid image."}
	}
	// The budget was charged from the header, so a decoded image larger than
	// the header declared is refused. (Smaller is legitimate: a GIF's first
	// frame may cover only part of its logical screen.)
	b := img.Bounds()
	if b.Dx() > cfg.Width || b.Dy() > cfg.Height {
		return nil, "", &ValidationError{"Failed to decode image. Please ensure the file is a valid image."}
	}

	// Crop the central square, then scale it. (imaging.Fill gives the same
	// picture, but for a thin image it scales the long side up by
	// AvatarSize/short side before cropping: ~1.5GiB for a 10000x2 PNG.)
	side := min(b.Dx(), b.Dy())
	square := imaging.CropCenter(img, side, side)
	resized := imaging.Resize(square, AvatarSize, AvatarSize, imaging.Lanczos)

	// Encode as JPEG for consistent output
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, resized, &jpeg.Options{Quality: 85}); err != nil {
		return nil, "", fmt.Errorf("failed to encode image: %w", err)
	}

	return buf.Bytes(), "image/jpeg", nil
}

// extensionForContentType returns the file extension for a content type.
func extensionForContentType(contentType string) string {
	switch contentType {
	case "image/jpeg":
		return ".jpg"
	case "image/png":
		return ".png"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	default:
		return ".jpg"
	}
}

// extractKeyFromURL extracts the storage key from a full URL.
func extractKeyFromURL(rawURL string) string {
	// Parse the URL properly to handle query params, fragments, etc.
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}

	// Get the path and extract last two components
	urlPath := parsed.Path
	if urlPath == "" {
		return ""
	}

	// Split path and get last two parts (e.g., "avatars/userid.jpg")
	parts := splitPath(urlPath)
	if len(parts) < 2 {
		return ""
	}

	return parts[len(parts)-2] + "/" + parts[len(parts)-1]
}

// splitPath splits a URL path into its components, filtering empty strings.
func splitPath(p string) []string {
	var parts []string
	for _, part := range strings.Split(p, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// ValidationError represents an avatar validation error.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}
