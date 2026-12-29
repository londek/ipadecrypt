package appstore

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestPlatformVersionLookupItemParsesDeviceFamilies(t *testing.T) {
	var out platformVersionLookupResult

	body := []byte(`{"results":{"123456":{"deviceFamilies":["tvos"],"offers":[]}}}`)
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}

	item := out.Results["123456"]
	if !slices.Equal(item.DeviceFamilies, []string{"tvos"}) {
		t.Fatalf("DeviceFamilies = %v, want [tvos]", item.DeviceFamilies)
	}
}
