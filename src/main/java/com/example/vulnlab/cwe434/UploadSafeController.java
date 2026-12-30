package com.example.vulnlab.cwe434;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Iterator;
import java.util.UUID;

/**
 * Unrestricted File Upload - versiones CORREGIDAS. En las cuatro: la imagen se decodifica y se
 * vuelve a codificar, el nombre lo genera el servidor y el directorio no se sirve por HTTP.
 */
@RestController
@RequestMapping("/api/cwe434")
public class UploadSafeController {

    private static final int MAX_BYTES = 2_000_000;
    private static final int MAX_SIDE = 4000;

    private final Path uploads;

    public UploadSafeController(@Value("${lab.data-dir}") String dataDir) {
        this.uploads = Path.of(dataDir, "safe-uploads");
    }

    // v1: validacion del contenido real
    @PostMapping("/v1/safe")
    public String v1(@RequestParam MultipartFile file) throws IOException {
        return storeImage(file.getBytes());
    }

    // v2: el Content-Type es solo un filtro previo, decide el contenido
    @PostMapping("/v2/safe")
    public String v2(@RequestParam MultipartFile file) throws IOException {
        if (!"image/png".equals(file.getContentType())) {
            reject();
        }
        return storeImage(file.getBytes());
    }

    // v3: lista blanca de extension ademas del contenido
    @PostMapping("/v3/safe")
    public String v3(@RequestParam MultipartFile file) throws IOException {
        if (!String.valueOf(file.getOriginalFilename()).toLowerCase().endsWith(".png")) {
            reject();
        }
        return storeImage(file.getBytes());
    }

    // v4: el nombre del cliente se ignora
    public record Avatar(String filename, String data) { }

    @PostMapping("/v4/safe")
    public String v4(@RequestBody Avatar avatar) throws IOException {
        if (avatar.data() == null || avatar.data().length() > MAX_BYTES * 4 / 3 + 4) {
            reject();
        }
        return storeImage(Base64.getDecoder().decode(avatar.data()));
    }

    private String storeImage(byte[] content) throws IOException {
        if (content.length > MAX_BYTES) {
            reject();
        }
        BufferedImage image = readPng(content);
        String name = UUID.randomUUID() + ".png";
        ImageIO.write(image, "png", uploads.resolve(name).toFile());
        return name;
    }

    /** Comprueba formato y dimensiones antes de reservar memoria para los pixeles. */
    private BufferedImage readPng(byte[] content) throws IOException {
        try (ImageInputStream in = ImageIO.createImageInputStream(new ByteArrayInputStream(content))) {
            Iterator<ImageReader> readers = ImageIO.getImageReaders(in);
            if (!readers.hasNext()) {
                reject();
            }
            ImageReader reader = readers.next();
            try {
                reader.setInput(in);
                if (!"png".equalsIgnoreCase(reader.getFormatName())
                        || reader.getWidth(0) > MAX_SIDE || reader.getHeight(0) > MAX_SIDE) {
                    reject();
                }
                return reader.read(0);
            } finally {
                reader.dispose();
            }
        }
    }

    private void reject() {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "fichero no permitido");
    }
}
