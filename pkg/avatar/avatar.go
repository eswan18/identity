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
	resizedData, outputContentType, err := ResizeImage(bytes.NewReader(data), detectedType)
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
// pixel buffer plus the cropped copy imaging.Fill makes of it (see decodeCost).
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

// croppedCopyBytesPerPixel is what imaging.Fill adds on top of the decoded
// image: it crops to the target aspect ratio into a new NRGBA image (4 bytes
// per pixel, up to the whole source) before resizing.
const croppedCopyBytesPerPixel = 4

// decodeCost estimates the peak bytes ResizeImage needs for an image with
// this header: its decoded buffer plus the cropped NRGBA copy. Unknown color
// models are charged as 16-bit RGBA, the most a stdlib decoder allocates.
func decodeCost(cfg image.Config) int64 {
	var bpp int64
	switch m := cfg.ColorModel; {
	case isPalette(m), m == color.GrayModel, m == color.AlphaModel:
		bpp = 1
	case m == color.Gray16Model, m == color.Alpha16Model:
		bpp = 2
	case m == color.YCbCrModel:
		bpp = 3 // 4:4:4 worst case; subsampled JPEGs use less
	case m == color.RGBAModel, m == color.NRGBAModel, m == color.CMYKModel, m == color.NYCbCrAModel:
		bpp = 4
	default:
		bpp = 8
	}
	return int64(cfg.Width) * int64(cfg.Height) * (bpp + croppedCopyBytesPerPixel)
}

func isPalette(m color.Model) bool {
	_, ok := m.(color.Palette)
	return ok
}

// ResizeImage resizes an image to the standard avatar dimensions.
// Returns the resized image data and content type (always JPEG for consistency).
//
// The image header is read and judged (dimensions, decodeCost) before the
// image is decoded, so an image too large to process is refused without its
// pixels ever being allocated.
func ResizeImage(input io.Reader, contentType string) ([]byte, string, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read image: %w", err)
	}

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

	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", &ValidationError{"Failed to decode image. Please ensure the file is a valid image."}
	}
	if cfg.Width > MaxImageDimension || cfg.Height > MaxImageDimension || decodeCost(cfg) > maxDecodeBytes {
		return nil, "", &ValidationError{fmt.Sprintf(
			"Image dimensions too large. Please upload an image of at most about 12 megapixels and %dx%d pixels.",
			MaxImageDimension, MaxImageDimension)}
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, "", &ValidationError{"Invalid image dimensions"}
	}

	release, err := membudget.Default.Acquire(decodeCost(cfg))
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
	if b := img.Bounds(); b.Dx() > cfg.Width || b.Dy() > cfg.Height {
		return nil, "", &ValidationError{"Failed to decode image. Please ensure the file is a valid image."}
	}

	// Resize to fit within AvatarSize x AvatarSize, maintaining aspect ratio
	// Then crop to square from center
	resized := imaging.Fill(img, AvatarSize, AvatarSize, imaging.Center, imaging.Lanczos)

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
