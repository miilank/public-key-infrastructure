package com.ib.backend.service.impl;

import com.ib.backend.model.enums.UserRole;
import com.sendgrid.Method;
import com.sendgrid.Request;
import com.sendgrid.SendGrid;
import com.sendgrid.helpers.mail.Mail;
import com.sendgrid.helpers.mail.objects.Email;
import com.sendgrid.helpers.mail.objects.Personalization;
import com.ib.backend.model.*;
import com.ib.backend.service.EmailService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;

@Service
public class EmailServiceImpl implements EmailService {

    private final SendGrid sg;
    private final String fromEmail;
    @Value("${app.frontend.activation-url:http://localhost:4200/activate?token=}")
    private String activationUrl;
    @Value("${app.frontend.activation-url:http://localhost:4200/activate-ca?token=}")
    private String caActivationUrl;

    public EmailServiceImpl(@Value("${sendgrid.api.key}") String apiKey, @Value("${sendgrid.from.email}") String fromEmail) {
        this.sg = new SendGrid(apiKey);
        this.fromEmail = fromEmail;
    }
    @Override
    public void sendActivationEmail(User user){
        String token = user.getActivationToken();
        String activationLink;
        if (user.getRole() == UserRole.CA)
            activationLink = caActivationUrl + token;
        else
            activationLink = activationUrl + token;
        Email from = new Email(fromEmail, "PKI System 15");
        Email to = new Email(user.getEmail());
        Personalization  personalization = new Personalization ();
        personalization.addDynamicTemplateData("firstName", user.getFirstName());
        personalization.addDynamicTemplateData("activationLink", activationLink);
        personalization.addTo(to);

        Mail mail = new Mail();
        mail.setFrom(from);
        mail.addPersonalization(personalization);
        mail.setTemplateId("d-6ec72de76d314ae8a8706f83466359c9");
        Request request = new Request();
        try {
            request.setMethod(Method.POST);
            request.setEndpoint("mail/send");
            request.setBody(mail.build());

            sg.api(request);
        } catch (IOException e) {
            throw new RuntimeException("Failed to send activation email", e);
        }
    }


}
