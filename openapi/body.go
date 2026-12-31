package openapi

import (
	"bytes"
	"maps"
	"mime"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

const (
	formURLEncodedMediaType = "application/x-www-form-urlencoded"
	multipartMediaType      = "multipart/form-data"

	fileContent = "vulnapi"

	jsonMediaType = "application/json"
	// binaryName is the schema format of files and the label of binary bodies.
	binaryName = "binary"
)

func isJSONMediaType(mediaType string) bool {
	return mediaType == jsonMediaType || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
}

func isXMLMediaType(mediaType string) bool {
	return mediaType == "application/xml" || mediaType == "text/xml" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+xml"))
}

// mediaTypePriority orders the request body media types vulnapi can
// generate; unsupported media types return -1.
func mediaTypePriority(mediaType string) int {
	switch {
	case mediaType == jsonMediaType:
		return 0
	case isJSONMediaType(mediaType):
		return 1
	case mediaType == formURLEncodedMediaType:
		return 2
	case mediaType == multipartMediaType:
		return 3
	case isXMLMediaType(mediaType):
		return 4
	case mediaType == "text/plain":
		return 5
	default:
		return -1
	}
}

// bodyMediaTypes lists the content types of requestBody vulnapi can generate,
// preferred first, and whether it declares any it cannot.
func bodyMediaTypes(requestBody *openapi3.RequestBody, preferred string) (supported []string, unsupported []string) {
	priority := func(contentType string) int {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil {
			return -1
		}
		if preferred != "" && mediaType == preferred && mediaTypePriority(mediaType) >= 0 {
			return 0
		}
		if p := mediaTypePriority(mediaType); p >= 0 {
			return p + 1
		}
		return -1
	}

	for _, contentType := range slices.Sorted(maps.Keys(requestBody.Content)) {
		if priority(contentType) < 0 {
			unsupported = append(unsupported, contentType)
			continue
		}
		supported = append(supported, contentType)
	}
	slices.SortStableFunc(supported, func(a, b string) int { return priority(a) - priority(b) })
	return supported, unsupported
}

// encodeRequestBody serialises value and returns it with the content type to
// send it with.
func (g generator) encodeRequestBody(contentType string, content *openapi3.MediaType, value interface{}) ([]byte, string, error) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, "", err
	}

	var body []byte
	switch {
	case isJSONMediaType(mediaType):
		body, err = marshalJSON(value)
	case mediaType == formURLEncodedMediaType:
		body = encodeForm(content, value)
	case mediaType == multipartMediaType:
		return g.encodeMultipart(content, value)
	case isXMLMediaType(mediaType):
		body, err = encodeXML(content.Schema.Value, value)
	default:
		body = []byte(formatValue(value, ""))
	}
	return body, contentType, err
}

// encodeForm serialises the properties of value following their encoding:
// arrays repeat their key unless explode is false, and objects are
// JSON-encoded unless the style is deepObject.
func encodeForm(content *openapi3.MediaType, value interface{}) []byte {
	form := url.Values{}
	object, _ := value.(map[string]interface{})
	for key, v := range object {
		method := content.Encoding[key].SerializationMethod()
		switch typed := v.(type) {
		case []interface{}:
			if !method.Explode {
				form.Set(key, formatValue(typed, ""))
				continue
			}
			for _, item := range typed {
				form.Add(key, formatValue(item, ""))
			}
		case map[string]interface{}:
			if method.Style != openapi3.SerializationDeepObject {
				form.Set(key, formatValue(typed, ""))
				continue
			}
			for name, property := range typed {
				form.Set(key+"["+name+"]", formatValue(property, ""))
			}
		default:
			form.Set(key, formatValue(v, ""))
		}
	}
	return []byte(form.Encode())
}

func isBinarySchema(schema *openapi3.Schema) bool {
	return schema != nil && schema.Type.Is("string") && (schema.Format == binaryName || schema.ContentMediaType != "")
}

var quoteEscaper = strings.NewReplacer("\\", "\\\\", `"`, "\\\"", "\r", "", "\n", "")

// encodeMultipart writes one part per property of value, a file one for binary
// properties. The boundary comes from the seed, so that bodies are repeatable.
func (g generator) encodeMultipart(content *openapi3.MediaType, value interface{}) ([]byte, string, error) {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	if err := writer.SetBoundary("vulnapi" + g.faker.LetterN(24)); err != nil {
		return nil, "", err
	}

	object, _ := value.(map[string]interface{})
	for _, name := range slices.Sorted(maps.Keys(object)) {
		schema := propertySchema(content.Schema.Value, name)
		var declared string
		if encoding := content.Encoding[name]; encoding != nil {
			declared, _, _ = strings.Cut(encoding.ContentType, ",")
		}

		values := []interface{}{object[name]}
		if items, ok := object[name].([]interface{}); ok {
			values, schema = items, itemsSchema(schema)
		}

		for _, v := range values {
			header := textproto.MIMEHeader{}
			disposition := `form-data; name="` + quoteEscaper.Replace(name) + `"`
			data, contentType := formatValue(v, ""), ""
			switch {
			case isBinarySchema(schema):
				disposition += `; filename="vulnapi.bin"`
				data, contentType = fileContent, "application/octet-stream"
				if schema.ContentMediaType != "" {
					contentType = schema.ContentMediaType
				}
			default:
				if _, ok := v.(map[string]interface{}); ok {
					contentType = jsonMediaType
				}
			}
			if declared != "" {
				contentType = strings.TrimSpace(declared)
			}

			header.Set("Content-Disposition", disposition)
			if contentType != "" {
				header.Set("Content-Type", contentType)
			}
			part, err := writer.CreatePart(header)
			if err != nil {
				return nil, "", err
			}
			if _, err := part.Write([]byte(data)); err != nil {
				return nil, "", err
			}
		}
	}

	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), writer.FormDataContentType(), nil
}
