package com.otpwithsecurity.service;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.otpwithsecurity.entity.BlacklistedToken;
import com.otpwithsecurity.repository.BlacklistedTokenRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.*;

import java.util.Date;

@Service
public class LogoutService {

    @Autowired
    private BlacklistedTokenRepository repository;

    @Autowired
    private JWTService jwtService;

    public void logout(String token) {
        BlacklistedToken blacklistedToken = new BlacklistedToken();
        blacklistedToken.setToken(token);

        Date expiry = JWT.require(Algorithm.HMAC256("secret"))
                .build()
                .verify(token)
                .getExpiresAt();

        blacklistedToken.setExpiryDate(expiry);

        repository.save(blacklistedToken);
    }

}
