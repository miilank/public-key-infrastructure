package com.ib.backend.service.impl;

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
    @Override
    public void sendActivationEmail(User user) {
        System.out.println("------------------------------------------");
        System.out.println(user.getActivationToken());
        System.out.println("--------------------");
        System.out.println(user.getVerificationChallengeSolution());
        System.out.println("------------------------------------------");

    }

//    private final SendGrid sg;
//    private final String fromEmail;
//    @Value("${app.frontend.activation-url:http://localhost:4200/activate?token=}")
//    private String activationUrl;
//
//    public EmailServiceImpl(@Value("${sendgrid.api.key}") String apiKey, @Value("${sendgrid.from.email}") String fromEmail) {
//        this.sg = new SendGrid(apiKey);
//        this.fromEmail = fromEmail;
//    }
//    @Override
//    public void sendActivationEmail(User user){
//        String token = user.getActivationToken();
//        String activationLink = activationUrl + token;
//        Email from = new Email(fromEmail, "UberPLUS");
//        Email to = new Email(user.getEmail());
//        Personalization  personalization = new Personalization ();
//        personalization.addDynamicTemplateData("firstName", user.getFirstName());
//        personalization.addDynamicTemplateData("activationLink", activationLink);
//        personalization.addTo(to);
//
//        Mail mail = new Mail();
//        mail.setFrom(from);
//        mail.addPersonalization(personalization);
//        mail.setTemplateId("d-cfc193aca9e34d6998b0fff380c38d92");
//        Request request = new Request();
//        try {
//            request.setMethod(Method.POST);
//            request.setEndpoint("mail/send");
//            request.setBody(mail.build());
//
//            sg.api(request);
//        } catch (IOException e) {
//            throw new RuntimeException("Failed to send activation email", e);
//        }
//    }


}
