package com.example.AuthenticationPage.entity;

import jakarta.persistence.*;
import lombok.Data;

@Entity
@Data
@Table(name = "users")
public class Login {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true)
    private String username;   // email

    private String password;   // null for OAuth users

    private String provider;   // GOOGLE / LOCAL
}