package openapi

import (
	"bytes"
	"encoding/xml"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/getkin/kin-openapi/openapi3"
)

const defaultXMLRoot = "root"

// xmlName turns name into a valid XML name, so that nothing in a document can
// add markup to the generated one.
func xmlName(name string) string {
	mapped := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, name)
	if first := []rune(mapped); len(first) == 0 || (!unicode.IsLetter(first[0]) && first[0] != '_') {
		return "_" + mapped
	}
	return mapped
}

// xmlElement returns the element of a value of schema called name, with the
// namespace declaration its xml object asks for.
func xmlElement(schema *openapi3.Schema, name string) xml.StartElement {
	var prefix, namespace string
	if schema != nil && schema.XML != nil {
		if schema.XML.Name != "" {
			name = schema.XML.Name
		}
		prefix, namespace = schema.XML.Prefix, schema.XML.Namespace
	}

	name = xmlName(name)
	declaration := "xmlns"
	if prefix != "" {
		prefix = xmlName(prefix)
		name, declaration = prefix+":"+name, declaration+":"+prefix
	}
	element := xml.StartElement{Name: xml.Name{Local: name}}
	if namespace != "" {
		element.Attr = []xml.Attr{{Name: xml.Name{Local: declaration}, Value: namespace}}
	}
	return element
}

// propertySchema returns the schema of the property name of schema, looking
// into the subschemas getSchemaValue builds the value from.
func propertySchema(schema *openapi3.Schema, name string) *openapi3.Schema {
	return findProperty(schema, name, 0)
}

// findProperty stops at maximumDepth: a schema can be part of itself.
func findProperty(schema *openapi3.Schema, name string, depth int) *openapi3.Schema {
	if schema == nil || depth > maximumDepth {
		return nil
	}
	if property := schema.Properties[name]; property != nil {
		return property.Value
	}
	for _, refs := range []openapi3.SchemaRefs{schema.AllOf, schema.OneOf, schema.AnyOf} {
		for _, ref := range refs {
			if ref != nil {
				if found := findProperty(ref.Value, name, depth+1); found != nil {
					return found
				}
			}
		}
	}
	return nil
}

func itemsSchema(schema *openapi3.Schema) *openapi3.Schema {
	if schema == nil || schema.Items == nil {
		return nil
	}
	return schema.Items.Value
}

// writeXML writes value, built from schema, as the element name. Items of an
// array repeat the element, inside a wrapping one when the schema says so.
func writeXML(encoder *xml.Encoder, schema *openapi3.Schema, name string, value interface{}) error {
	items, isArray := value.([]interface{})
	if isArray {
		wrapped := schema != nil && schema.XML != nil && schema.XML.Wrapped
		itemName := name
		if schema != nil && schema.XML != nil && schema.XML.Name != "" {
			itemName = schema.XML.Name
		}
		wrapper := xmlElement(schema, name)
		if wrapped {
			if err := encoder.EncodeToken(wrapper); err != nil {
				return err
			}
		}
		for _, item := range items {
			if err := writeXML(encoder, itemsSchema(schema), itemName, item); err != nil {
				return err
			}
		}
		if wrapped {
			return encoder.EncodeToken(wrapper.End())
		}
		return nil
	}

	element := xmlElement(schema, name)
	object, isObject := value.(map[string]interface{})
	var children []string
	for _, key := range slices.Sorted(maps.Keys(object)) {
		property := propertySchema(schema, key)
		if property != nil && property.XML != nil && property.XML.Attribute {
			attribute := xmlElement(property, key)
			element.Attr = append(element.Attr, xml.Attr{Name: attribute.Name, Value: formatValue(object[key], "")})
			element.Attr = append(element.Attr, attribute.Attr...)
			continue
		}
		children = append(children, key)
	}

	if err := encoder.EncodeToken(element); err != nil {
		return err
	}
	if isObject {
		for _, key := range children {
			if err := writeXML(encoder, propertySchema(schema, key), key, object[key]); err != nil {
				return err
			}
		}
	} else if err := encoder.EncodeToken(xml.CharData(formatValue(value, ""))); err != nil {
		return err
	}
	return encoder.EncodeToken(element.End())
}

// encodeXML writes value as an XML document, without any DOCTYPE or entity
// declaration.
func encodeXML(schema *openapi3.Schema, value interface{}) ([]byte, error) {
	root := defaultXMLRoot
	if schema.Title != "" {
		root = schema.Title
	}

	// a document has one root: items of a top-level array are put inside it
	if items, ok := value.([]interface{}); ok {
		value = map[string]interface{}{"item": items}
		schema = &openapi3.Schema{XML: schema.XML, Properties: openapi3.Schemas{"item": openapi3.NewSchemaRef("", &openapi3.Schema{Items: schema.Items})}}
	}

	var buf bytes.Buffer
	encoder := xml.NewEncoder(&buf)
	if err := writeXML(encoder, schema, root, value); err != nil {
		return nil, err
	}
	if err := encoder.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
