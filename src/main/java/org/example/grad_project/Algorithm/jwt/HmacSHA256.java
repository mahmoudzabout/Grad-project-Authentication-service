package org.example.grad_project.Algorithm.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.example.grad_project.jwt.JwtPayload;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.TimeUnit;

@Service("HmacSHA256")
public class HmacSHA256 implements JwtAlgorithmStrategy {
    String secretKey;
    public HmacSHA256(){
        secretKey=generateKey();
    }

    private String generateKey(){
        try {
            KeyGenerator keygen=KeyGenerator.getInstance("HmacSHA256");
            SecretKey sec=keygen.generateKey();
            return Base64.getEncoder().encodeToString(sec.getEncoded());
        }catch (NoSuchAlgorithmException e){
            throw new RuntimeException("run time",e);
        }
    }
    public String generateAccessToken(String username ,long expirationMillis) {

        return JwtPayload.builder()
                .subject(username)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(expirationMillis)))
                .signingKey(Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey)))
                .algorithm(SignatureAlgorithm.HS256)
                .build().toToken();
    }

    public String generateRefreshToken(String username,long expirationMillis) {

        return JwtPayload.builder()
                .subject(username)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toMillis(expirationMillis)))
                .signingKey(Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey)))
                .algorithm(SignatureAlgorithm.HS256)
                .build().toToken();
    }

    public Claims extractAllClaims(String token) {

        return Jwts.parserBuilder()
                .setSigningKey(Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey)))
                .build().parseClaimsJws(token).getBody();

    }

    public boolean validateToken(String token, UserDetails userDetails) {
        Claims claims = extractAllClaims(token);
        String userName = claims.getSubject();
        boolean isTokenExpired = claims.getExpiration().before(new Date());

        return (userName.equals(userDetails.getUsername()) && !isTokenExpired);
    }
}

