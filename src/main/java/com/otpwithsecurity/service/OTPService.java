package com.otpwithsecurity.service;

import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class OTPService {

    private Map<String, String> otpStorage = new HashMap<>();

    public String generateOtp(String username) {
        String otp = String.valueOf(new Random().nextInt(900000) + 100000);
        otpStorage.put(username, otp);
        return otp;
    }

    public boolean validateOtp(String username, String otp) {
        String storedOtp = otpStorage.get(username);
        return storedOtp != null && storedOtp.equals(otp);
    }
}
