import java.io.File;
import java.util.*;
import org.apache.maven.settings.*;
import org.apache.maven.settings.building.*;

public class Probe {
  public static void main(String[] a) throws Exception {
    File[] files = new File(a[0]).listFiles((d, n) -> n.endsWith(".xml"));
    Arrays.sort(files);
    SettingsBuilder b = new DefaultSettingsBuilderFactory().newInstance();
    for (File f : files) {
      DefaultSettingsBuildingRequest r = new DefaultSettingsBuildingRequest();
      r.setUserSettingsFile(f);
      r.setSystemProperties(System.getProperties());
      Properties env = new Properties();
      for (Map.Entry<String,String> e : System.getenv().entrySet()) env.setProperty("env." + e.getKey(), e.getValue());
      r.getSystemProperties().putAll(env);
      StringBuilder sb = new StringBuilder(f.getName().replace(".xml", "")).append('\t');
      try {
        SettingsBuildingResult res = b.build(r);
        List<String> ms = new ArrayList<>();
        for (Mirror m : res.getEffectiveSettings().getMirrors())
          ms.add(m.getId() + "|" + m.getMirrorOf() + "|" + (m.getMirrorOfLayouts() == null ? "" : m.getMirrorOfLayouts()));
        sb.append(ms.isEmpty() ? "none" : String.join(" ; ", ms));
        if (!res.getProblems().isEmpty()) sb.append("\twarn: ").append(res.getProblems().get(0).getMessage().replace('\n', ' '));
      } catch (SettingsBuildingException e) {
        sb.append("FAILS\t").append(e.getProblems().get(0).getMessage().replace('\n', ' '));
      }
      System.out.println(sb.length() > 260 ? sb.substring(0, 260) : sb);
    }
  }
}
