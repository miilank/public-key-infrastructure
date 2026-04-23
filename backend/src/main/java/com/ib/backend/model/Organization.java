package com.ib.backend.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Entity
@Table(name = "organizations")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Organization {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Integer id;

    @OneToOne(mappedBy = "organization", cascade = CascadeType.ALL)
    private OrganizationKey encryptionKey;

    @Column(nullable = false, unique = true)
    private String name;

    @Column
    @OneToMany(mappedBy = "organization")
    private List<User> members;
}
