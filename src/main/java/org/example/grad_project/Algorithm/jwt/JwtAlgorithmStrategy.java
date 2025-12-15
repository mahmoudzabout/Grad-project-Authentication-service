package org.example.grad_project.Algorithm.jwt;

import io.jsonwebtoken.Claims;
import org.springframework.security.core.userdetails.UserDetails;

public interface JwtAlgorithmStrategy {
    String generateAccessToken(String subject, long expirationMillis);
    String generateRefreshToken(String subject, long expirationMillis);
    boolean validateToken(String token, UserDetails userDetails);
    Claims extractAllClaims(String token);
}
