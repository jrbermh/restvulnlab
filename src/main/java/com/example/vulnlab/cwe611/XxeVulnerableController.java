package com.example.vulnlab.cwe611;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.xml.sax.Attributes;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** XML External Entity (CWE-611) - versiones VULNERABLES. */
@RestController
@RequestMapping(value = "/api/cwe611", produces = "text/plain")
public class XxeVulnerableController {

    // v1: DocumentBuilderFactory con configuracion por defecto
    @PostMapping(value = "/v1/vuln", consumes = "application/xml")
    public String v1(@RequestBody String xml)
            throws ParserConfigurationException, SAXException, IOException {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return doc.getDocumentElement().getTextContent();
    }

    // v2: SAX sobre un fichero subido
    @PostMapping("/v2/vuln")
    public String v2(@RequestParam MultipartFile file)
            throws ParserConfigurationException, SAXException, IOException {
        StringBuilder text = new StringBuilder();
        SAXParserFactory.newInstance().newSAXParser().parse(file.getInputStream(), new DefaultHandler() {
            @Override
            public void startElement(String uri, String local, String name, Attributes attributes) {
                text.append(name).append(": ");
            }

            @Override
            public void characters(char[] ch, int start, int length) {
                text.append(ch, start, length);
            }
        });
        return text.toString();
    }

    // v3: StAX habilitando expresamente DTD y entidades externas
    @PostMapping("/v3/vuln")
    public String v3(@RequestParam String xml) throws XMLStreamException {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, true);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, true);
        XMLStreamReader reader = factory.createXMLStreamReader(new StringReader(xml));
        StringBuilder text = new StringBuilder();
        while (reader.hasNext()) {
            reader.next();
            if (reader.isCharacters()) {
                text.append(reader.getText());
            }
        }
        return text.toString();
    }

    // v4: XML en Base64 en una cabecera, procesado mediante Transformer en otra capa
    @GetMapping("/v4/vuln")
    public String v4(@RequestHeader("X-Payload") String payload) throws TransformerException {
        return transform(source(payload));
    }

    private StreamSource source(String encoded) {
        String xml = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
        return new StreamSource(new StringReader(xml));
    }

    private String transform(StreamSource source) throws TransformerException {
        StringWriter out = new StringWriter();
        TransformerFactory.newInstance().newTransformer().transform(source, new StreamResult(out));
        return out.toString();
    }
}
