package com.example.vulnlab.cwe611;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.xml.sax.Attributes;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.sax.SAXSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.xml.sax.InputSource;

/** XML External Entity - versiones CORREGIDAS (DTD prohibido). */
@RestController
@RequestMapping(value = "/api/cwe611", produces = "text/plain")
public class XxeSafeController {

    private static final String NO_DOCTYPE = "http://apache.org/xml/features/disallow-doctype-decl";

    // v1: DocumentBuilderFactory endurecido
    @PostMapping(value = "/v1/safe", consumes = "application/xml")
    public String v1(@RequestBody String xml)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(NO_DOCTYPE, true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        Document doc = factory.newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return doc.getDocumentElement().getTextContent();
    }

    // v2: SAX endurecido
    @PostMapping("/v2/safe")
    public String v2(@RequestParam MultipartFile file)
            throws ParserConfigurationException, SAXException, IOException {
        StringBuilder text = new StringBuilder();
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.setFeature(NO_DOCTYPE, true);
        factory.newSAXParser().parse(file.getInputStream(), new DefaultHandler() {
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

    // v3: StAX sin DTD ni entidades externas
    @PostMapping("/v3/safe")
    public String v3(@RequestParam String xml) throws XMLStreamException {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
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

    // v4: el Transformer recibe un parser SAX que rechaza DOCTYPE
    @GetMapping("/v4/safe")
    public String v4(@RequestHeader("X-Payload") String payload)
            throws TransformerException, ParserConfigurationException, SAXException {
        String xml = new String(Base64.getDecoder().decode(payload), StandardCharsets.UTF_8);
        SAXParserFactory parsers = SAXParserFactory.newInstance();
        parsers.setNamespaceAware(true);
        parsers.setFeature(NO_DOCTYPE, true);
        SAXSource source = new SAXSource(parsers.newSAXParser().getXMLReader(),
                new InputSource(new StringReader(xml)));

        TransformerFactory factory = TransformerFactory.newInstance();
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        StringWriter out = new StringWriter();
        factory.newTransformer().transform(source, new StreamResult(out));
        return out.toString();
    }
}
