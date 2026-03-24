package com.otpwithsecurity.service;

import com.otpwithsecurity.dto.APIResponse;
import com.otpwithsecurity.dto.UserDto;
import com.otpwithsecurity.entity.User;
import com.otpwithsecurity.repository.UserRepository;
import org.springframework.beans.BeanUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private UserRepository userRepository;

    public APIResponse<?> saveDeatils(UserDto userDto) {
        if(userRepository.existsByEmail(userDto.getEmail())) {
            APIResponse<String>res=new APIResponse<>();
            res.setData("Registration Failed!");
            res.setStatus(200);
            res.setMessage("Already Exist!");
            return res;
        }
        if(userRepository.existsByUsername(userDto.getUsername())) {
            APIResponse<String>res=new APIResponse<>();
            res.setData("Registration Failed!");
            res.setStatus(200);
            res.setMessage("Already Exist!");
            return res;
        }
        User user=new User();
        BeanUtils.copyProperties(userDto,user);
        user.setPassword(passwordEncoder.encode(userDto.getPassword()));
        user.setRole("ROLE_ADMIN");
        userRepository.save(user);
        APIResponse<UserDto>res=new APIResponse<>();
        res.setData(userDto);
        res.setStatus(200);
        res.setMessage("User saved successfully");
        return res;
    }
}
