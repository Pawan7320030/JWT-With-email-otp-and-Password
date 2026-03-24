package com.otpwithsecurity.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class WelcomeMessage {
    @GetMapping("/msg")
    public String msg(){
        return "Welcome to OTP with security";
    }
}
