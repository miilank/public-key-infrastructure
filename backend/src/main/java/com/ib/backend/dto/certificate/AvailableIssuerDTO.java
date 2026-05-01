package com.ib.backend.dto.certificate;

import lombok.*;

@Data
@AllArgsConstructor
@NoArgsConstructor
@Getter
@Setter
public class AvailableIssuerDTO {
    private Long id;
    private String commonName;
    private String type;
    private String organizationName;
}
