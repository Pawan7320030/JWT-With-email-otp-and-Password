package com.otpwithsecurity.dto;

import lombok.*;

@Getter
@Setter
public class OtpVerifyDto {
    private String username;
    private String otp;
}
