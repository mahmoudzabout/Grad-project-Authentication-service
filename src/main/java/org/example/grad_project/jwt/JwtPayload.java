package org.example.grad_project.jwt;


import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.security.Key;
import java.util.Date;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class JwtPayload {
    private String subject;
    private Date issuedAt;
    private Date expiration;
    private Key signingKey;
    private SignatureAlgorithm algorithm = SignatureAlgorithm.HS256;

    public String toToken() {
        return Jwts.builder()
                .setSubject(subject)
                .setIssuedAt(issuedAt)
                .setExpiration(expiration)
                .signWith(signingKey, algorithm)
                .compact();
    }
}

