package com.otpwithsecurity.controller;

import com.otpwithsecurity.dto.*;
import com.otpwithsecurity.entity.User;
import com.otpwithsecurity.repository.UserRepository;
import com.otpwithsecurity.service.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.parameters.P;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@CrossOrigin(origins = "*")
public class UserController {
    @Autowired
    private EmailService emailService;
    @Autowired
    private OTPService otpService;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private UserService userService;
    @Autowired
    private LogoutService logoutService;
@Autowired
private JWTService jwtService;
    @PostMapping("/signup")
    public ResponseEntity<APIResponse<?>> signup(@RequestBody UserDto userDto) {
        APIResponse<?> res = userService.saveDeatils(userDto);
        return new ResponseEntity<>(res, HttpStatus.CREATED);
    }

    @PostMapping("/login")
    public ResponseEntity<APIResponse<String>> login(@RequestBody LoginDto loginDto) {
        APIResponse<String> response = new APIResponse<>();
        UsernamePasswordAuthenticationToken token = new UsernamePasswordAuthenticationToken(loginDto.getUsername(), loginDto.getPassword());
        Authentication authenticate = authenticationManager.authenticate(token);
        try {
            if (authenticate.isAuthenticated()) {
                String generatetokrn = jwtService.generatetokrn(loginDto.getUsername(), authenticate.getAuthorities().iterator().next().getAuthority());
                response.setMessage("success");
                response.setData(generatetokrn);
                response.setStatus(200);
                return new ResponseEntity<>(response, HttpStatus.OK);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        response.setMessage("Failed");
        response.setData("invalid user!");
        response.setStatus(409);
        return new ResponseEntity<>(response, HttpStatus.OK);

    }
    @GetMapping("/profile")
    public ResponseEntity<String> getUserProfile(@AuthenticationPrincipal UserDetails userDetails) {
        return new ResponseEntity<>("Welcome Admin As! "+userDetails.getUsername(),HttpStatus.OK);

    }
    @PostMapping("/send-otp")
    public ResponseEntity<String> sendOtp(@RequestBody OtpRequestDto dto) {
        User user = userRepository.findByUsername(dto.getUsername());

        String otp = otpService.generateOtp(dto.getUsername());
        emailService.sendOtp(user.getEmail(), otp);

        return ResponseEntity.ok("OTP sent to email");
    }
    @PostMapping("/verify-otp")
    public ResponseEntity<APIResponse<String>> verifyOtp(@RequestBody OtpVerifyDto dto) {

        APIResponse<String> response = new APIResponse<>();

        if (otpService.validateOtp(dto.getUsername(), dto.getOtp())) {

            User user = userRepository.findByUsername(dto.getUsername());

            String token = jwtService.generatetokrn(
                    user.getUsername(),
                    user.getRole()
            );

            response.setMessage("Login successful");
            response.setData(token);
            response.setStatus(200);

            return ResponseEntity.ok(response);
        }

        response.setMessage("Invalid OTP");
        response.setStatus(401);
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(response);
    }
    @PostMapping("/logout")
    public ResponseEntity<String> logout(HttpServletRequest request) {

        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            logoutService.logout(token);
            return ResponseEntity.ok("Logged out successfully");
        }

        return ResponseEntity.badRequest().body("Invalid token");
    }
}