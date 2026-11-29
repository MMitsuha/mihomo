package router

import (
	"bufio"
	"errors"
	"io"
	"math"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// VisitGeoEntries streams a GeoSiteList or GeoIPList one encoded entry at a
// time. The entry aliases the scanner buffer and is valid only during visit.
func VisitGeoEntries(r io.Reader, visit func(entry []byte) error) error {
	scanner := bufio.NewScanner(r)
	// Grow only as bytes actually arrive; a truncated length prefix must
	// never cause an allocation of the size it claims.
	scanner.Buffer(make([]byte, 32*1024), math.MaxInt)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if len(data) == 0 {
			return 0, nil, nil
		}
		_, _, n := protowire.ConsumeField(data)
		if n < 0 {
			err := protowire.ParseError(n)
			if !atEOF && errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, nil, nil
			}
			return 0, nil, err
		}
		return n, data[:n], nil
	})
	for scanner.Scan() {
		field := scanner.Bytes()
		number, typ, n := protowire.ConsumeTag(field)
		if number == 1 && typ == protowire.BytesType {
			entry, _ := protowire.ConsumeBytes(field[n:])
			if err := visit(entry); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// VisitGeoFields walks the length-delimited fields of a protobuf message in
// wire order, skipping other fields and reporting malformed wire data.
func VisitGeoFields(data []byte, visit func(number protowire.Number, payload []byte) error) error {
	for len(data) > 0 {
		number, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}
		data = data[n:]
		if typ == protowire.BytesType {
			payload, n := protowire.ConsumeBytes(data)
			if n < 0 {
				return protowire.ParseError(n)
			}
			if err := visit(number, payload); err != nil {
				return err
			}
			data = data[n:]
		} else {
			n = protowire.ConsumeFieldValue(number, typ, data)
			if n < 0 {
				return protowire.ParseError(n)
			}
			data = data[n:]
		}
	}
	return nil
}

// GeoEntryCountry reads the last country_code, including when it follows the
// records. Singular protobuf fields use the last occurrence on the wire.
func GeoEntryCountry(entry []byte) (string, error) {
	var country string
	err := VisitGeoFields(entry, func(num protowire.Number, field []byte) error {
		if num == 1 {
			if !utf8.Valid(field) {
				return errors.New("invalid UTF-8 in geodata country code")
			}
			country = string(field)
		}
		return nil
	})
	return country, err
}
