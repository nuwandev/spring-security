package edu.nuwandev.security.util;

import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Encoders;
public class KeyGen {
    public static void main(String[] args) {
        var key = Keys.secretKeyFor(SignatureAlgorithm.HS256).getEncoded();
        System.out.println(Encoders.BASE64.encode(key));
    }
}
