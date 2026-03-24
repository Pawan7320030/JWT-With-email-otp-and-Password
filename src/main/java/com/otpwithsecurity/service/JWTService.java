package com.otpwithsecurity.service;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.springframework.stereotype.Service;

import java.util.Date;

@Service
public class JWTService {
    private static final String SECRET_KEY = "secret";
    private static final long EXPIRATION_TIME = 864000000;
    public String generatetokrn(String username,String role){
        return
                JWT.create()
                        .withSubject(username)
                        .withClaim("role","role")
                        .withIssuedAt(new Date())
                        .withExpiresAt(new Date(System.currentTimeMillis()+EXPIRATION_TIME))
                        .sign(Algorithm.HMAC256(SECRET_KEY));
    }
    public String retriveTokenWithSubjec(String token){
        return
                JWT.require(Algorithm.HMAC256(SECRET_KEY)).build().verify(token).getSubject();
    }
}
