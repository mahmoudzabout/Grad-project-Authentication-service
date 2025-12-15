package org.example.grad_project.service;

import io.jsonwebtoken.Claims;
import org.example.grad_project.Algorithm.jwt.JwtAlgorithmStrategy;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.util.concurrent.TimeUnit;


@Service
public class AuthService {
    private JwtAlgorithmStrategy jwtAlgorithm;

    public AuthService(@Qualifier("HmacSHA256") JwtAlgorithmStrategy jwtAlgorithmStrategy){
        this.jwtAlgorithm=jwtAlgorithmStrategy;
    }

    public String generateAccessToken(String username) {
        return jwtAlgorithm.generateAccessToken(username, TimeUnit.MINUTES.toMillis(10));
    }

    public String generateRefreshToken(String username) {
        return jwtAlgorithm.generateRefreshToken(username, TimeUnit.DAYS.toMillis(7));
    }

    public boolean validateToken(String token, UserDetails userDetails) {
        return jwtAlgorithm.validateToken(token, userDetails);
    }

    public Claims extractAllClaims(String token) {
        return jwtAlgorithm.extractAllClaims(token);
    }
}
