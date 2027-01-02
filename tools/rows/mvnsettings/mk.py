#!/usr/bin/env python3
"""Settings-file shapes for the mirror reader: each is XML Maven may accept."""
import sys, pathlib
out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
M = "<mirror><id>corp</id><mirrorOf>*</mirrorOf><url>https://repo.example.test/maven</url></mirror>"
def S(body, head='<?xml version="1.0" encoding="UTF-8"?>\n'):
    return head + body
shapes = {
 "01-control": S(f"<settings><mirrors>{M}</mirrors></settings>"),
 "02-namespace": S(f'<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.2.0 https://maven.apache.org/xsd/settings-1.2.0.xsd">\n  <mirrors>\n    <mirror>\n      <id>corp</id>\n      <mirrorOf>\n        *\n      </mirrorOf>\n      <url>https://repo.example.test/maven</url>\n    </mirror>\n  </mirrors>\n</settings>\n'),
 "03-close-space-mirror": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf><url>u</url></mirror ></mirrors></settings>"),
 "04-close-space-mirrorOf": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf ><url>u</url></mirror></mirrors></settings>"),
 "05-close-space-mirrors": S(f"<settings><mirrors>{M}</mirrors ></settings>"),
 "06-close-newline-mirror": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf><url>u</url></mirror\n></mirrors></settings>"),
 "07-cdata-value": S("<settings><mirrors><mirror><id>corp</id><mirrorOf><![CDATA[*]]></mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "08-charref-value": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>&#42;</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "09-comment-in-value": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*<!-- everything --></mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "10-comment-before-value": S("<settings><mirrors><mirror><id>corp</id><mirrorOf><!-- was central -->*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "11-attr-on-mirror": S('<settings><mirrors><mirror xml:space="preserve"><id>corp</id><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>'),
 "12-attr-with-gt": S('<settings><mirrors note="a>b"><mirror><id>corp</id><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>'),
 "13-prefixed-root": S(f'<m:settings xmlns:m="http://maven.apache.org/SETTINGS/1.2.0"><m:mirrors><m:mirror><m:id>corp</m:id><m:mirrorOf>*</m:mirrorOf><m:url>u</m:url></m:mirror></m:mirrors></m:settings>'),
 "14-two-mirrors-blocks": S(f"<settings><mirrors>{M}</mirrors><mirrors><mirror><id>b</id><mirrorOf>central</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "15-mirror-outside-mirrors": S(f"<settings>{M}</settings>"),
 "16-commented-out-block": S(f"<settings><mirrors><!-- {M} --></mirrors></settings>"),
 "17-commented-then-real": S(f"<settings><mirrors><!-- <mirror><id>old</id><mirrorOf>central</mirrorOf><url>u</url></mirror> -->{M}</mirrors></settings>"),
 "18-mirrors-in-server-config": S("<settings><servers><server><id>s</id><configuration><mirrors><mirror><id>x</id><mirrorOf>*</mirrorOf></mirror></mirrors></configuration></server></servers></settings>"),
 "19-no-id": S("<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "20-no-mirrorOf": S("<settings><mirrors><mirror><id>corp</id><url>u</url></mirror></mirrors></settings>"),
 "21-empty-mirrorOf": S("<settings><mirrors><mirror><id>corp</id><mirrorOf> </mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "22-bom-crlf": "\ufeff" + S(f"<settings>\r\n<mirrors>\r\n{M}\r\n</mirrors>\r\n</settings>\r\n"),
 "23-no-decl": f"<settings><mirrors>{M}</mirrors></settings>",
 "24-doctype": S(f"<!DOCTYPE settings>\n<settings><mirrors>{M}</mirrors></settings>"),
 "25-pi-before": S(f"<?note <settings><mirrors></mirrors></settings> ?>\n<settings><mirrors>{M}</mirrors></settings>"),
 "26-entity-in-id": S("<settings><mirrors><mirror><id>a&amp;b</id><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "27-uppercase-tags": S("<settings><Mirrors><Mirror><id>corp</id><mirrorOf>*</mirrorOf><url>u</url></Mirror></Mirrors></settings>"),
 "28-property-home": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>${user.home}</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "29-property-undefined": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>${no.such}</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "30-property-env": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>${env.PROBE_MIRROR_OF}</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "31-two-mirrorOf": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>central</mirrorOf><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "32-unknown-child-first": S("<settings><mirrors><mirror><name>Corp</name><blocked>false</blocked><id>corp</id><url>u</url><mirrorOf>*</mirrorOf></mirror></mirrors></settings>"),
 "33-layouts": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*</mirrorOf><url>u</url><layout>default</layout><mirrorOfLayouts>default,legacy</mirrorOfLayouts></mirror></mirrors></settings>"),
 "34-selfclosed-mirrors": S("<settings><mirrors/></settings>"),
 "35-cdata-holding-block": S(f"<settings><pluginGroups><pluginGroup><![CDATA[<mirrors>{M}</mirrors>]]></pluginGroup></pluginGroups></settings>"),
 "36-unterminated-comment": S(f"<settings><mirrors>{M}</mirrors></settings><!-- end"),
 "37-trailing-text": S(f"<settings><mirrors>{M}</mirrors></settings>\n\n"),
 "38-mirror-wrapped-tags": S("<settings>\n<mirrors\n>\n<mirror\n>\n<id\n>corp</id\n>\n<mirrorOf\n>*</mirrorOf\n>\n<url>u</url>\n</mirror\n>\n</mirrors\n>\n</settings\n>\n"),
 "39-tab-in-open-tag": S("<settings><mirrors\t><mirror\t><id>corp</id><mirrorOf\t>*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "40-value-with-entity-gt": S("<settings><mirrors><mirror><id>corp</id><mirrorOf>*,!a&gt;b</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "41-nested-mirror-in-mirror": S("<settings><mirrors><mirror><id>a</id><mirrorOf>central</mirrorOf><url>u</url></mirror><mirror><id>b</id><mirrorOf>*</mirrorOf><url>u</url></mirror></mirrors></settings>"),
 "42-profile-mirrors-property": S("<settings><profiles><profile><id>p</id><properties><mirrors>x</mirrors></properties></profile></profiles><mirrors>" + M + "</mirrors></settings>"),
}
for name, text in shapes.items():
    (out / f"{name}.xml").write_bytes(text.encode("utf-8"))
print(len(shapes))
