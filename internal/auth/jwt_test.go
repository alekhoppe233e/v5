package auth

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTPrecisionPreservation(t *testing.T) {
	secret := []byte("test-secret")
	largeID := int64(9223372036854775807) // MaxInt64

	// 1. Generate Token
	claims := CustomClaims{
		UserID: largeID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(secret)
	if err != nil {
		t.Fatalf("Failed to sign token: %v", err)
	}

	// 2. Parse Token
	parsedToken, err := jwt.ParseWithClaims(tokenString, &CustomClaims{}, func(token *jwt.Token) (interface{}, error) {
		return secret, nil
	})
	if err != nil {
		t.Fatalf("Failed to parse token: %v", err)
	}

	parsedClaims, ok := parsedToken.Claims.(*CustomClaims)
	if !ok || !parsedToken.Valid {
		t.Fatalf("Token is invalid or claims type assertion failed")
	}

	// 3. Assert Precision
	if parsedClaims.UserID != largeID {
		t.Errorf("Precision loss detected! Expected %d, got %d", largeID, parsedClaims.UserID)
	}
}
