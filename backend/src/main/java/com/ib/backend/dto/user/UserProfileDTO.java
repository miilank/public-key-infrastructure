package com.ib.backend.dto.user;

import com.ib.backend.model.User;
import com.ib.backend.model.enums.UserRole;
import jakarta.persistence.Column;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data @NoArgsConstructor @AllArgsConstructor
public class UserProfileDTO {
    protected Integer id;
    private String email;
    private String firstName;
    private String lastName;
    private UserRole role;
    private String organization;
    private boolean twoFactorEnabled;

    public UserProfileDTO(User user) {
        id = user.getId();
        email = user.getEmail();
        firstName = user.getFirstName();
        lastName = user.getLastName();
        role = user.getRole();
        organization = user.getOrganization();
        twoFactorEnabled = user.isTwoFactorEnabled();
    }
}
