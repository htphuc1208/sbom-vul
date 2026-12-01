'use strict';

window.StudioFixtures = (() => {
  const component = (id, group, name, version, parent, scope = 'direct') => ({
    id, group, name, version, parent, scope, type: 'library',
    purl: group ? `pkg:maven/${group}/${name}${version ? '@' + version : ''}` : null,
  });
  const components = [
    component('text', 'org.apache.commons', 'commons-text', '1.9', 'root'),
    component('io', 'commons-io', 'commons-io', null, 'text', 'transitive'),
    component('log', 'org.apache.logging.log4j', 'log4j-core', '2.14.1', 'root'),
    component('jackson', 'com.fasterxml.jackson.core', 'jackson-databind', '2.13.3', 'root'),
    component('gson', 'com.google.code.gson', 'gson', null, 'jackson', 'transitive'),
    component('slf4j', 'org.slf4j', 'slf4j-api', '2.0.9', 'log', 'transitive'),
    component('http', 'org.apache.httpcomponents', 'httpclient', '4.5.14', 'root'),
    component('codec', 'commons-codec', 'commons-codec', '1.16.0', 'http', 'transitive'),
    component('auth', 'com.atlas', 'auth-core', '1.3.1', 'root'),
    component('vendor', null, 'vendor-profile', '2.0.0', null, 'unknown'),
    component('yaml', 'org.yaml', 'snakeyaml', '1.31', 'root'),
    component('pool', 'org.apache.commons', 'commons-pool2', '2.11.1', 'root'),
  ];
  const previous = components.filter(c => !['pool', 'vendor'].includes(c.id)).map(c => ({
    ...c,
    ...({
      text: {version: '1.8', purl: 'pkg:maven/org.apache.commons/commons-text@1.8'},
      io: {version: '2.7', purl: 'pkg:maven/commons-io/commons-io@2.7'},
      gson: {version: '2.8.7', purl: 'pkg:maven/com.google.code.gson/gson@2.8.7'},
    })[c.id],
  }));
  const hidden = component('collections', 'commons-collections', 'commons-collections', '3.2.1', 'text', 'inferred');
  const proposals = [
    {
      id: 'version-io', component: 'io', title: 'Điền phiên bản còn thiếu', before: 'Chưa có version', version: '2.6',
      confidence: 'high', source: 'sbom', summary: 'Metadata Maven trong bộ mẫu chỉ ra một tọa độ phiên bản nhất quán.',
      candidates: [{version: '2.6', confidence: 'high', reason: 'Tọa độ trùng với metadata Maven mẫu.'}],
      evidence: [{type: 'Registry', name: 'Maven metadata', detail: 'Mục commons-io:commons-io:2.6 trong snapshot registry minh họa.'}],
    },
    {
      id: 'version-log', component: 'log', title: 'Đối chiếu phiên bản khai báo', before: '2.14.1', version: '2.17.2',
      confidence: 'high', source: 'artifact', summary: 'Checksum của JAR lồng khớp với một JAR tham chiếu trong bộ mẫu.',
      candidates: [{version: '2.17.2', confidence: 'high', reason: 'Checksum toàn JAR và metadata nhất quán.'}],
      evidence: [{type: 'Artifact', name: 'BOOT-INF/lib/log4j-core.jar', detail: 'Checksum SHA-256 khớp với bản tham chiếu trong bộ mẫu.'},
        {type: 'Registry', name: 'Maven POM', detail: 'groupId và artifactId nhất quán với mục SBOM.'}],
    },
    {
      id: 'version-gson', component: 'gson', title: 'Xác minh phiên bản nhập nhằng', before: 'Chưa có version', version: null,
      confidence: 'medium', source: 'artifact', summary: 'Hai phiên bản khớp cùng một tập class. Các class phân biệt phiên bản chưa được quan sát.',
      candidates: [{version: '2.8.7', confidence: 'medium', matches: '42 / 183', reason: 'Đồng hạng theo số class khớp.'},
        {version: '2.8.8', confidence: 'medium', matches: '42 / 184', reason: 'Đồng hạng theo số class khớp.'},
        {version: '2.8.9', confidence: 'weak', matches: '12 / 184', excluded: true, reason: 'Dưới ngưỡng tỷ lệ khớp của bộ mẫu.'}],
      evidence: [{type: 'Bytecode', name: '42 class khớp', detail: 'Gson, JsonElement và TypeAdapter nằm trong phần bytecode được nhận diện.'},
        {type: 'Giới hạn', name: 'Thiếu class phân biệt', detail: 'Chưa có đủ tín hiệu để chọn giữa 2.8.7 và 2.8.8.'}],
    },
    {
      id: 'add-collections', component: 'collections', title: 'Bổ sung component đóng gói', before: 'Chưa khai báo', version: '3.2.1',
      confidence: 'medium', source: 'artifact', summary: 'Fingerprint cho thấy component có thể xuất hiện trong artifact mẫu.',
      candidates: [{version: '3.2.1', confidence: 'medium', matches: '118 / 458', reason: 'Ứng viên duy nhất vượt ngưỡng trong kho mẫu.'}],
      evidence: [{type: 'Bytecode', name: '118 class khớp', detail: 'So khớp từng phần cho tập class commons-collections trong JAR mẫu.'},
        {type: 'Đồ thị', name: 'Cạnh suy luận trong bộ mẫu', detail: 'Đường dẫn mẫu qua commons-text. Cần kiểm chứng bằng đồ thị build.'}],
    },
  ];
  const advisories = [
    {id: 'DEMO-001', component: 'text', title: 'Advisory mẫu cho commons-text', severity: 'Critical', versions: ['1.8', '1.9'], fixed: '1.10.0'},
    {id: 'DEMO-002', component: 'io', title: 'Advisory mẫu cho commons-io', severity: 'High', versions: ['2.6'], fixed: '2.7'},
    {id: 'DEMO-003', component: 'log', title: 'Advisory mẫu cho log4j-core', severity: 'Critical', versions: ['2.14.1'], fixed: '2.17.2'},
    {id: 'DEMO-004', component: 'jackson', title: 'Advisory mẫu cho jackson-databind', severity: 'High', versions: ['2.13.3'], fixed: '2.13.5'},
    {id: 'DEMO-005', component: 'gson', title: 'Advisory trên mọi ứng viên', severity: 'High', versions: ['2.8.7', '2.8.8'], fixed: '2.8.9'},
    {id: 'DEMO-006', component: 'gson', title: 'Advisory phụ thuộc phiên bản', severity: 'Medium', versions: ['2.8.7'], fixed: '2.8.8'},
    {id: 'DEMO-007', component: 'collections', title: 'Advisory mẫu cho component khôi phục', severity: 'High', versions: ['3.2.1'], fixed: '3.2.2'},
    {id: 'DEMO-008', component: 'yaml', title: 'Advisory mẫu cho snakeyaml', severity: 'Medium', versions: ['1.31'], fixed: '1.33'},
  ];
  return {components, previous, proposals, advisories, hidden};
})();
