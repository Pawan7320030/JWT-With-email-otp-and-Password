package com.otpwithsecurity.config;

import com.otpwithsecurity.repository.BlacklistedTokenRepository;
import com.otpwithsecurity.repository.UserRepository;
import com.otpwithsecurity.service.JWTService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

@Component
public class JWTFilter extends OncePerRequestFilter {
    @Autowired
    private BlacklistedTokenRepository blacklistRepo;
    @Autowired
    private JWTService jwtService;
    @Autowired
    private UserRepository userRepository;
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");
        if(authHeader!=null && authHeader.startsWith("Bearer ")){
            String token = authHeader.substring(7).trim();
            if (blacklistRepo.existsByToken(token)) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                return;
            }
            String username = jwtService.retriveTokenWithSubjec(token);
            if(username!=null&& SecurityContextHolder.getContext().getAuthentication()==null){
                var userInfo = userRepository.findByUsername(username);

                if(userInfo == null){
                    throw new UsernameNotFoundException("User not found");
                }
                var userDetails = new org.springframework.security.core.userdetails.User(
                        userInfo.getUsername(),
                        userInfo.getPassword(),
                        Collections.singleton(new SimpleGrantedAuthority(userInfo.getRole()))
                );
                var authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }

        }
        filterChain.doFilter(request,response);
    }
}
