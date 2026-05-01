package com.ib.backend.dto.certificate;

import com.ib.backend.model.enums.SanType;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class SanEntryDTO {
    private SanType type;
    private String value;
}
