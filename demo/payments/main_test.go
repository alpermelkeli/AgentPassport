package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"kya.dev/kyaverify"
)

func TestAmountIsWhatTheHandlerWillUse(t *testing.T) {
	// Go matches JSON keys case-insensitively and lets the last one win; both readers must agree on that.
	body := []byte(`{"iban":"TR000000000000000000000000","amount":1,"AMOUNT":9000,"currency":"TRY"}`)
	checked, err := amount(nil, body)
	if err != nil {
		t.Fatal(err)
	}
	s := &payments{}
	w := httptest.NewRecorder()
	s.create(w, httptest.NewRequest("POST", "/v1/payments", strings.NewReader(string(body))))
	if w.Code != 201 || s.list[0].Amount.String() != checked {
		t.Errorf("checked %s, paid %s", checked, s.list[0].Amount)
	}
}

func TestBadPayments(t *testing.T) {
	for _, body := range []string{"", "null", "{}", `{"iban":"TR000000000000000000000000","amount":0,"currency":"TRY"}`,
		`{"iban":"TR000000000000000000000000","amount":5,"currency":"EUR"}`, `{"iban":"x","amount":5,"currency":"TRY"}`} {
		w := httptest.NewRecorder()
		(&payments{}).create(w, httptest.NewRequest("POST", "/v1/payments", strings.NewReader(body)))
		if w.Code < 400 {
			t.Errorf("%s was accepted", body)
		}
	}
}

func TestNobodyPaysWithoutAPassport(t *testing.T) {
	handler, err := newHandler(kyaverify.Config{Issuer: "http://127.0.0.1:1", Audience: "pay.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer handler.Close()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/v1/payments", strings.NewReader(`{}`)))
	if w.Code != 401 {
		t.Errorf("got %d", w.Code)
	}
}
